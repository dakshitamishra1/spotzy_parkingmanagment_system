"""Google OpenID Connect login and account actions. Provider credentials never become Spotzy tokens."""

import secrets
from collections import OrderedDict
from dataclasses import dataclass
from hashlib import sha256
from threading import Lock
from time import monotonic, time
from typing import Literal
from uuid import UUID

import httpx2
import jwt
from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.httpx_client import OAuth2Client
from pydantic import SecretStr

from app.config.settings import settings
from app.schemas.auth import normalize_email
from app.utils.security import generate_opaque_token, hash_opaque_token

_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_TOKEN_URL = "https://oauth2.googleapis.com/token"
_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
_keys = jwt.PyJWKClient("https://www.googleapis.com/oauth2/v3/certs", timeout=5)


class GoogleSignInError(Exception):
    """A login attempt or provider response failed validation."""


class GoogleUnavailable(Exception):
    """Missing configuration or a temporary provider failure."""


@dataclass(frozen=True, repr=False)
class GoogleIdentity:
    subject: str
    email: str
    name: str


@dataclass(frozen=True, repr=False)
class AccountAction:
    kind: Literal["link", "set_password"]
    user_id: UUID
    family_id: UUID
    credential_digest: bytes

    @classmethod
    def link(cls, user_id: UUID, family_id: UUID, password_hash: str):
        # Changing the password must also invalidate a link in progress.
        return cls("link", user_id, family_id, sha256(password_hash.encode()).digest())

    @classmethod
    def reauthenticate(cls, user_id: UUID, family_id: UUID, subject: str):
        return cls(
            "set_password", user_id, family_id, sha256(subject.encode()).digest()
        )


@dataclass(frozen=True, repr=False)
class AuthorizationAttempt:
    browser_hash: str
    verifier: str
    nonce: str
    expires_at: float
    started_at: int
    action: AccountAction | None


# Only the server chooses the purpose. Proofs cannot be used as OAuth states.
_pending: OrderedDict[str, AuthorizationAttempt] = OrderedDict()
_proofs: OrderedDict[str, tuple[float, AccountAction]] = OrderedDict()
_lock = Lock()
_MAX_PENDING = 4096


def _client() -> OAuth2Client:
    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        raise GoogleUnavailable
    return OAuth2Client(
        client_id=settings.GOOGLE_CLIENT_ID,
        client_secret=settings.GOOGLE_CLIENT_SECRET.get_secret_value(),
        redirect_uri=settings.google_redirect_uri,
        scope="openid email profile",
        token_endpoint_auth_method="client_secret_post",
        code_challenge_method="S256",
        timeout=8,
        follow_redirects=False,
    )


def start_authorization(action: AccountAction | None = None) -> tuple[str, SecretStr]:
    browser = generate_opaque_token()
    state = generate_opaque_token()
    verifier = secrets.token_urlsafe(48)
    nonce = secrets.token_urlsafe(32)
    options = {}
    if action:
        options["prompt"] = "select_account"
        if action.kind == "set_password":
            options["max_age"] = "0"
            options["claims"] = '{"id_token":{"auth_time":{"essential":true}}}'
    with _client() as client:
        url, _ = client.create_authorization_url(
            _AUTH_URL,
            state=state.get_secret_value(),
            nonce=nonce,
            code_verifier=verifier,
            **options,
        )
    with _lock:
        now = monotonic()
        while _pending and next(iter(_pending.values())).expires_at <= now:
            _pending.popitem(last=False)
        if len(_pending) >= _MAX_PENDING:
            raise GoogleUnavailable
        _pending[hash_opaque_token(state)] = AuthorizationAttempt(
            hash_opaque_token(browser),
            verifier,
            nonce,
            now + settings.OAUTH_STATE_MINUTES * 60,
            int(time()),
            action,
        )
    return url, browser


def consume_attempt(state: str, browser: str) -> AuthorizationAttempt:
    try:
        key = hash_opaque_token(state)
        browser_hash = hash_opaque_token(browser)
    except ValueError:
        raise GoogleSignInError from None
    with _lock:
        attempt = _pending.get(key)
        if not attempt or not secrets.compare_digest(
            attempt.browser_hash, browser_hash
        ):
            raise GoogleSignInError
        # Only one callback may exchange this code, even concurrently.
        del _pending[key]
    if attempt.expires_at <= monotonic():
        raise GoogleSignInError
    return attempt


def _verify_identity(encoded: str, attempt: AuthorizationAttempt) -> GoogleIdentity:
    header = jwt.get_unverified_header(encoded)
    kid = header.get("kid")
    if header.get("alg") != "RS256" or not isinstance(kid, str) or not kid:
        raise GoogleSignInError
    key = _keys.get_signing_key(kid)
    claims = jwt.decode(
        encoded,
        key.key,
        algorithms=["RS256"],
        issuer=_ISSUERS,
        audience=settings.GOOGLE_CLIENT_ID,
        options={
            "strict_aud": True,
            "require": [
                "iss",
                "aud",
                "sub",
                "exp",
                "iat",
                "email",
                "email_verified",
                "nonce",
            ],
        },
    )
    subject = claims["sub"]
    if (
        not 1 <= len(subject) <= 255
        or not subject.isascii()
        or not subject.isprintable()
        or not subject.strip()
        or claims["email_verified"] is not True
        or claims.get("azp", settings.GOOGLE_CLIENT_ID) != settings.GOOGLE_CLIENT_ID
        or not isinstance(claims["nonce"], str)
        or not secrets.compare_digest(claims["nonce"], attempt.nonce)
        or not isinstance(claims["email"], str)
    ):
        raise GoogleSignInError
    if attempt.action and attempt.action.kind == "set_password":
        # A newly issued token can represent an old Google session.
        authenticated = claims.get("auth_time")
        if type(
            authenticated
        ) is not int or not attempt.started_at <= authenticated <= int(time()):
            raise GoogleSignInError
    email = normalize_email(claims["email"])
    name = claims.get("name")
    if not isinstance(name, str) or not name.isprintable() or not name.strip():
        name = email.split("@", 1)[0]
    return GoogleIdentity(subject, email, name.strip()[:120])


def exchange_code(attempt: AuthorizationAttempt, code: str | None) -> GoogleIdentity:
    if not code or len(code) > 2048 or not code.isascii() or not code.isprintable():
        raise GoogleSignInError
    try:
        with _client() as client:
            result = client.fetch_token(
                _TOKEN_URL,
                grant_type="authorization_code",
                code=code,
                code_verifier=attempt.verifier,
            )
        encoded = result.get("id_token")
        if not isinstance(encoded, str):
            raise GoogleSignInError
        identity = _verify_identity(encoded, attempt)
        if attempt.expires_at <= monotonic():
            raise GoogleSignInError
        return identity
    except (httpx2.HTTPError, jwt.PyJWKClientConnectionError):
        raise GoogleUnavailable from None
    except (OAuthError, jwt.PyJWTError, ValueError, TypeError, OverflowError):
        raise GoogleSignInError from None


def issue_password_proof(action: AccountAction) -> SecretStr:
    if action.kind != "set_password":
        raise GoogleSignInError
    proof = generate_opaque_token()
    with _lock:
        now = monotonic()
        while _proofs and next(iter(_proofs.values()))[0] <= now:
            _proofs.popitem(last=False)
        if len(_proofs) >= _MAX_PENDING:
            raise GoogleUnavailable
        _proofs[hash_opaque_token(proof)] = (
            now + settings.OAUTH_STATE_MINUTES * 60,
            action,
        )
    return proof


def consume_password_proof(raw: str, expected: AccountAction) -> bool:
    try:
        key = hash_opaque_token(raw)
    except ValueError:
        return False
    with _lock:
        proof = _proofs.get(key)
        if proof is None or proof[1] != expected:
            return False
        del _proofs[key]
        return proof[0] > monotonic()
