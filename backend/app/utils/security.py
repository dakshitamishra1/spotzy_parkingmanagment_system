"""Shared password and opaque token helpers. No database or HTTP side effects."""

import hashlib
import re
import secrets

from argon2 import Type, extract_parameters
from argon2.exceptions import InvalidHashError
from pwdlib import PasswordHash
from pwdlib.exceptions import HashVerificationError, UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher
from pydantic import SecretStr

_MEMORY_KIB = 65536
_ITERATIONS = 3
_PARALLELISM = 4
_passwords = PasswordHash(
    (
        Argon2Hasher(
            type=Type.ID,
            memory_cost=_MEMORY_KIB,
            time_cost=_ITERATIONS,
            parallelism=_PARALLELISM,
        ),
    )
)
# Do comparable work when the account is missing or only supports Google.
_DUMMY_HASH = _passwords.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    """Hash the exact password after the caller has validated registration policy."""
    if not isinstance(password, str) or not password:
        raise ValueError("A non-empty password is required")
    try:
        return _passwords.hash(password)
    except UnicodeEncodeError:
        raise ValueError("Invalid password encoding") from None


def _supported_hash(encoded: str | None) -> bool:
    # Argon2 takes its resource costs from the stored hash during verification.
    if (
        not isinstance(encoded, str)
        or len(encoded) > 256
        or not encoded.isascii()
        or not encoded.isprintable()
    ):
        return False
    try:
        params = extract_parameters(encoded)
    except InvalidHashError:
        return False
    return (
        params.type is Type.ID
        and 0 < params.memory_cost <= _MEMORY_KIB
        and 0 < params.time_cost <= _ITERATIONS
        and 0 < params.parallelism <= _PARALLELISM
    )


def verify_password(password: str, password_hash: str | None) -> bool:
    """Return a generic failure for wrong passwords and unavailable credentials."""
    if not isinstance(password, str) or not password:
        return False
    if not _supported_hash(password_hash):
        password_hash = None
    try:
        matched = _passwords.verify(password, password_hash or _DUMMY_HASH)
    except (UnknownHashError, HashVerificationError, UnicodeEncodeError):
        return False
    return password_hash is not None and matched


def generate_opaque_token() -> SecretStr:
    """Create a URL-safe secret for refresh, email verification or password reset."""
    return SecretStr(secrets.token_urlsafe(32))


def hash_opaque_token(token: str | SecretStr) -> str:
    """Return the database lookup digest for a 32-byte URL-safe token."""
    if isinstance(token, SecretStr):
        token = token.get_secret_value()
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise ValueError("Invalid token format")
    return hashlib.sha256(token.encode("ascii")).hexdigest()
