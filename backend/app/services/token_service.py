"""Spotzy access JWTs and database-backed refresh sessions.

Call session operations inside a transaction. A refused rotation returns None so
the caller can commit any replay revocation before returning an HTTP error.
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import jwt
from pydantic import SecretStr
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config.settings import JWT_ALGORITHM, settings
from app.models import RefreshToken, Role, User
from app.schemas.token import AccessClaims
from app.utils.security import generate_opaque_token, hash_opaque_token

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class SessionTokens:
    access_token: SecretStr
    refresh_token: SecretStr
    refresh_expires_at: datetime


def _signing_key() -> str:
    if settings.JWT_SECRET is None:
        raise RuntimeError("Missing JWT signing key")
    return settings.JWT_SECRET.get_secret_value()


def create_access_token(user_id: UUID, family_id: UUID, role: Role) -> SecretStr:
    now = int(datetime.now(UTC).timestamp())
    claims = AccessClaims(
        sub=user_id,
        sid=family_id,
        jti=uuid4(),
        role=role,
        iss=settings.JWT_ISSUER,
        aud=settings.JWT_AUDIENCE,
        iat=now,
        exp=now + settings.ACCESS_TOKEN_MINUTES * 60,
        token_use="access",
    )
    return SecretStr(
        jwt.encode(
            claims.model_dump(mode="json"), _signing_key(), algorithm=JWT_ALGORITHM
        )
    )


def decode_access_token(token: str) -> AccessClaims:
    """Validate the signed identity. Authorization still requires a database lookup."""
    try:
        data = jwt.decode(
            token,
            _signing_key(),
            algorithms=[JWT_ALGORITHM],
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
            options={"require": list(AccessClaims.model_fields), "strict_aud": True},
        )
        claims = AccessClaims.model_validate(data)
    except (jwt.InvalidTokenError, ValueError, TypeError, OverflowError):
        raise jwt.InvalidTokenError("Invalid access token") from None
    if not 0 < claims.exp - claims.iat <= settings.ACCESS_TOKEN_MINUTES * 60:
        raise jwt.InvalidTokenError("Invalid access token")
    return claims


def _issue(
    db: Session, user: User, family_id: UUID, expires_at: datetime
) -> tuple[SessionTokens, RefreshToken]:
    secret = generate_opaque_token()
    row = RefreshToken(
        user_id=user.id,
        family_id=family_id,
        token_hash=hash_opaque_token(secret),
        expires_at=expires_at,
    )
    db.add(row)
    db.flush()  # PostgreSQL generates the id needed for replaced_by.
    tokens = SessionTokens(
        create_access_token(user.id, family_id, user.role), secret, expires_at
    )
    return tokens, row


def can_use_session(user: User) -> bool:
    """Allow active local password accounts without claiming email ownership."""
    return user.is_active and (
        user.email_verified_at is not None
        or (not settings.REQUIRE_EMAIL_VERIFICATION and user.password_hash is not None)
    )


def create_session(db: Session, user_id: UUID) -> SessionTokens | None:
    """Start a new family after the login service has checked credentials."""
    user = db.get(User, user_id, with_for_update=True, populate_existing=True)
    if not user or not can_use_session(user):
        return None
    now = datetime.now(UTC)
    user.last_login_at = now
    tokens, _ = _issue(
        db, user, uuid4(), now + timedelta(days=settings.REFRESH_TOKEN_DAYS)
    )
    return tokens


def _lock_session(db: Session, raw: str | None) -> tuple[User, RefreshToken] | None:
    if not raw:
        return None
    try:
        digest = hash_opaque_token(raw)
    except ValueError:
        return None

    # Lock the owner first, then read the token in a fresh statement. Requests
    # presenting different generations of the same family must also serialize.
    user = db.scalar(
        select(User)
        .join(RefreshToken, RefreshToken.user_id == User.id)
        .where(RefreshToken.token_hash == digest)
        .with_for_update(of=User)
        .execution_options(populate_existing=True)
    )
    if user is None:
        return None
    row = db.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == digest, RefreshToken.user_id == user.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return (user, row) if row is not None else None


def active_session_user(
    db: Session, raw: str | None, user_id: UUID, family_id: UUID
) -> User | None:
    """Lock the active account for a sensitive action in this login family."""
    locked = _lock_session(db, raw)
    if locked is None:
        return None
    user, row = locked
    if (
        user.id != user_id
        or row.family_id != family_id
        or row.revoked_at is not None
        or row.replaced_by is not None
        or row.expires_at <= datetime.now(UTC)
        or not can_use_session(user)
    ):
        return None
    return user


def _revoke(
    db: Session,
    user_id: UUID,
    family_id: UUID | None = None,
    *,
    keep: UUID | None = None,
) -> None:
    statement = update(RefreshToken).where(
        RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None)
    )
    if family_id is not None:
        statement = statement.where(RefreshToken.family_id == family_id)
    if keep is not None:
        statement = statement.where(RefreshToken.family_id != keep)
    db.execute(statement.values(revoked_at=datetime.now(UTC)))
    logger.info("Refresh sessions revoked for user %s", user_id)


def rotate_session(db: Session, raw: str | None) -> SessionTokens | None:
    locked = _lock_session(db, raw)
    if locked is None:
        return None
    user, row = locked
    if row.replaced_by is not None:
        _revoke(db, user.id, row.family_id)
        logger.warning("Refresh token reuse detected for user %s", user.id)
        return None
    now = datetime.now(UTC)
    if row.revoked_at is not None or row.expires_at <= now:
        return None
    if not can_use_session(user):
        _revoke(db, user.id, row.family_id)
        return None
    tokens, replacement = _issue(db, user, row.family_id, row.expires_at)
    row.revoked_at = now
    row.replaced_by = replacement.id
    db.flush()
    return tokens


def revoke_session(db: Session, raw: str | None) -> None:
    """End only the presented family, even if the cookie was just rotated."""
    locked = _lock_session(db, raw)
    if locked is not None:
        user, row = locked
        _revoke(db, user.id, row.family_id)


def revoke_all_sessions(db: Session, user_id: UUID) -> None:
    """For authenticated logout-all and password reset, within their transaction."""
    if db.get(User, user_id, with_for_update=True) is not None:
        _revoke(db, user_id)


def revoke_other_sessions(db: Session, user_id: UUID, family_id: UUID) -> None:
    """The caller holds the user lock for an authenticated password change."""
    _revoke(db, user_id, keep=family_id)
