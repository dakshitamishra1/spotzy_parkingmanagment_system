"""Account and verification operations run within the caller's transaction."""

import logging
from datetime import UTC, datetime, timedelta
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.config.settings import settings
from app.models import Role, TokenPurpose, User, VerificationToken
from app.schemas.auth import LoginRequest, RegisterRequest
from app.services.google_service import (
    AccountAction,
    GoogleIdentity,
    GoogleSignInError,
    issue_password_proof,
)
from app.services.token_service import (
    SessionTokens,
    active_session_user,
    create_session,
    revoke_all_sessions,
    revoke_other_sessions,
)
from app.utils.security import (
    generate_opaque_token,
    hash_opaque_token,
    hash_password,
    verify_password,
)

logger = logging.getLogger(__name__)


class EmailVerificationRequired(Exception):
    """Only raised after a valid password for an active account."""


class GoogleLinkRequired(Exception):
    """A matching email cannot establish ownership of an existing Spotzy account."""


def google_login(db: Session, identity: GoogleIdentity) -> SessionTokens | None:
    """Resolve by subject only. Never use a matching email to attach Google."""
    by_subject = select(User.id).where(User.google_subject == identity.subject)
    user_id = db.scalar(by_subject)
    if user_id is None:
        user_id = db.scalar(
            insert(User)
            .values(
                full_name=identity.name,
                email=identity.email,
                google_subject=identity.subject,
                email_verified_at=datetime.now(UTC),
                role=Role.USER,
            )
            .on_conflict_do_nothing()
            .returning(User.id)
        )
        if user_id is None:
            # Another callback may have registered the same subject concurrently.
            user_id = db.scalar(by_subject)
            if user_id is None:
                raise GoogleLinkRequired
    return create_session(db, user_id)


def _invalidate_tokens(db: Session, user: User, purpose: TokenPurpose) -> None:
    # The caller owns the new row or holds a lock on this account.
    now = datetime.now(UTC)
    db.execute(
        update(VerificationToken)
        .where(
            VerificationToken.user_id == user.id,
            VerificationToken.purpose == purpose,
            VerificationToken.used_at.is_(None),
        )
        .values(used_at=now)
    )


def _issue_token(db: Session, user: User, purpose: TokenPurpose) -> SecretStr:
    _invalidate_tokens(db, user, purpose)
    minutes = (
        settings.PASSWORD_RESET_MINUTES
        if purpose == TokenPurpose.PASSWORD_RESET
        else settings.EMAIL_VERIFICATION_MINUTES
    )
    secret = generate_opaque_token()
    db.add(
        VerificationToken(
            user_id=user.id,
            purpose=purpose,
            token_hash=hash_opaque_token(secret),
            expires_at=datetime.now(UTC) + timedelta(minutes=minutes),
        )
    )
    return secret


def register_user(db: Session, data: RegisterRequest) -> SecretStr | None:
    # Let PostgreSQL resolve competing registrations without a check-then-insert race.
    user = db.scalar(
        insert(User)
        .values(
            full_name=data.full_name,
            username=data.username,
            email=data.email,
            password_hash=hash_password(data.password.get_secret_value()),
            role=Role.USER,
        )
        .on_conflict_do_nothing()
        .returning(User)
    )
    if user is None or not settings.REQUIRE_EMAIL_VERIFICATION:
        return None
    return _issue_token(db, user, TokenPurpose.EMAIL_VERIFICATION)


def resend_verification(db: Session, email: str) -> SecretStr | None:
    if not settings.REQUIRE_EMAIL_VERIFICATION:
        return None
    user = db.scalar(
        select(User)
        .where(
            func.lower(User.email) == email,
            User.is_active,
            User.email_verified_at.is_(None),
        )
        .with_for_update()
    )
    if user is None:
        return None
    return _issue_token(db, user, TokenPurpose.EMAIL_VERIFICATION)


def _consume_token(db: Session, token: SecretStr, purpose: TokenPurpose) -> User | None:
    try:
        digest = hash_opaque_token(token)
    except ValueError:
        return None

    # All issuance and consumption paths lock the user before updating tokens.
    eligibility = (
        User.email_verified_at.is_(None)
        if purpose == TokenPurpose.EMAIL_VERIFICATION
        else User.email_verified_at.is_not(None) & User.password_hash.is_not(None)
    )
    user = db.scalar(
        select(User)
        .join(VerificationToken)
        .where(
            VerificationToken.token_hash == digest,
            VerificationToken.purpose == purpose,
            eligibility,
            User.is_active,
        )
        .with_for_update(of=User)
    )
    if user is None:
        return None
    now = datetime.now(UTC)
    used = db.scalar(
        update(VerificationToken)
        .where(
            VerificationToken.token_hash == digest,
            VerificationToken.user_id == user.id,
            VerificationToken.purpose == purpose,
            VerificationToken.used_at.is_(None),
            VerificationToken.expires_at > now,
        )
        .values(used_at=now)
        .returning(VerificationToken.id)
    )
    return user if used is not None else None


def verify_email(db: Session, token: SecretStr) -> bool:
    user = _consume_token(db, token, TokenPurpose.EMAIL_VERIFICATION)
    if user is None:
        return False
    user.email_verified_at = datetime.now(UTC)
    return True


def request_password_reset(db: Session, email: str) -> SecretStr | None:
    user = db.scalar(
        select(User)
        .where(
            func.lower(User.email) == email,
            User.is_active,
            User.email_verified_at.is_not(None),
            User.password_hash.is_not(None),
        )
        .with_for_update()
    )
    if user is None:
        return None
    return _issue_token(db, user, TokenPurpose.PASSWORD_RESET)


def _replace_password(db: Session, user: User, password: SecretStr) -> None:
    user.password_hash = hash_password(password.get_secret_value())
    _invalidate_tokens(db, user, TokenPurpose.PASSWORD_RESET)


def reset_password(db: Session, token: SecretStr, password: SecretStr) -> bool:
    user = _consume_token(db, token, TokenPurpose.PASSWORD_RESET)
    if user is None:
        return False
    _replace_password(db, user, password)
    revoke_all_sessions(db, user.id)
    return True


def change_password(
    db: Session, user: User, family_id: UUID, password: SecretStr
) -> None:
    _replace_password(db, user, password)
    revoke_other_sessions(db, user.id, family_id)


def set_first_password(
    db: Session, user: User, username: str | None, password: SecretStr
) -> bool:
    if user.password_hash is not None or user.google_subject is None:
        return False
    if user.username is None:
        if username is None:
            return False
        user.username = username
    elif username is not None and username != user.username.lower():
        return False
    _replace_password(db, user, password)
    return True


def password_login(db: Session, data: LoginRequest) -> SessionTokens | None:
    column = User.email if "@" in data.identifier else User.username
    user = db.scalar(
        select(User).where(func.lower(column) == data.identifier).with_for_update()
    )
    valid = verify_password(
        data.password.get_secret_value(), user.password_hash if user else None
    )
    if not valid or user is None or not user.is_active:
        logger.info("Password login rejected")
        return None
    if settings.REQUIRE_EMAIL_VERIFICATION and user.email_verified_at is None:
        raise EmailVerificationRequired
    return create_session(db, user.id)


def complete_google_action(
    db: Session, cookie: str | None, action: AccountAction, identity: GoogleIdentity
) -> SecretStr | None:
    """Recheck the original family and credential under lock before any mutation."""
    user = active_session_user(db, cookie, action.user_id, action.family_id)
    if user is None:
        raise GoogleSignInError
    if action.kind == "link":
        if (
            user.google_subject is not None
            or not user.password_hash
            or action
            != AccountAction.link(user.id, action.family_id, user.password_hash)
        ):
            raise GoogleSignInError
        # The database enforces subject uniqueness even across concurrent callbacks.
        user.google_subject = identity.subject
        return None
    if (
        user.password_hash is not None
        or user.google_subject != identity.subject
        or action
        != AccountAction.reauthenticate(user.id, action.family_id, identity.subject)
    ):
        raise GoogleSignInError
    return issue_password_proof(action)
