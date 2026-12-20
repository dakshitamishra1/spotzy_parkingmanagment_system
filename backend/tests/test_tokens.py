from datetime import UTC, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from secrets import token_urlsafe
from uuid import uuid4

import httpx2
import jwt
import pytest
from fastapi import Response

from app.config.settings import JWT_ALGORITHM, settings
from app.main import app
from app.models import Role
from app.routes.auth import (
    AUTH_PATH,
    REFRESH_COOKIE,
    clear_refresh_cookie,
    set_refresh_cookie,
)
from app.services.token_service import (
    SessionTokens,
    create_access_token,
    decode_access_token,
)
from app.utils.security import generate_opaque_token


def issue():
    return create_access_token(uuid4(), uuid4(), Role.USER).get_secret_value()


def test_jwt_identity_and_lifetime():
    user, family = uuid4(), uuid4()
    first, second = [
        decode_access_token(
            create_access_token(user, family, Role.ADMIN).get_secret_value()
        )
        for _ in range(2)
    ]
    assert first.sub == user and first.sid == family
    assert first.role == Role.ADMIN
    assert first.jti != second.jti
    assert first.exp - first.iat == settings.ACCESS_TOKEN_MINUTES * 60


@pytest.mark.parametrize(
    "change",
    [
        {"sub": "bad"},
        {"jti": "bad"},
        {"sid": "bad"},
        {"role": "OWNER"},
        {"iss": "other"},
        {"aud": "other"},
        {"aud": [settings.JWT_AUDIENCE]},
        {"token_use": "refresh"},
        {"exp": 0},
        {"iat": 2**40},
        {"iat": "1"},
        {"exp": 2**40},
        {"exp": True},
        {"sid": None},
    ],
)
def test_invalid_signed_claims(change):
    claims = decode_access_token(issue()).model_dump(mode="json")
    forged = jwt.encode(
        claims | change, settings.JWT_SECRET.get_secret_value(), algorithm=JWT_ALGORITHM
    )
    with pytest.raises(jwt.InvalidTokenError, match="Invalid access token"):
        decode_access_token(forged)


def test_reject_wrong_key_algorithm_missing_claims_and_malformed_token():
    claims = decode_access_token(issue()).model_dump(mode="json")
    key = settings.JWT_SECRET.get_secret_value()
    for token in (
        jwt.encode(claims, token_urlsafe(48), algorithm=JWT_ALGORITHM),
        jwt.encode(claims, key, algorithm="HS512"),
        jwt.encode(claims, None, algorithm="none"),
        jwt.encode(
            {k: v for k, v in claims.items() if k != "exp"},
            key,
            algorithm=JWT_ALGORITHM,
        ),
        "bad.token.input",
    ):
        with pytest.raises(jwt.InvalidTokenError, match="Invalid access token"):
            decode_access_token(token)


@pytest.mark.parametrize("secure", [False, True])
def test_refresh_cookie_scope_and_non_utc_expiry(secure, monkeypatch):
    monkeypatch.setattr(
        settings,
        "API_ORIGIN",
        "https://api.example.com" if secure else "http://localhost:8000",
    )
    expiry = (datetime.now(UTC) + timedelta(hours=2)).astimezone(
        timezone(timedelta(hours=5, minutes=30))
    )
    tokens = SessionTokens(
        create_access_token(uuid4(), uuid4(), Role.USER),
        generate_opaque_token(),
        expiry,
    )
    response = Response()
    set_refresh_cookie(response, tokens)
    cookie = SimpleCookie(response.headers["set-cookie"])[REFRESH_COOKIE]
    assert cookie.value == tokens.refresh_token.get_secret_value()
    assert parsedate_to_datetime(cookie["expires"]) == expiry.replace(microsecond=0)
    assert 0 < int(cookie["max-age"]) <= 7200
    cleared = Response()
    clear_refresh_cookie(cleared)
    deleted = SimpleCookie(cleared.headers["set-cookie"])[REFRESH_COOKIE]
    assert deleted["max-age"] == "0"
    for item in (cookie, deleted):
        assert item["httponly"] and bool(item["secure"]) is secure
        assert item["path"] == AUTH_PATH and not item["domain"]
        assert item["samesite"].lower() == "lax"


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refresh", "logout"])
@pytest.mark.parametrize(
    ("origin", "csrf"),
    [
        (None, "1"),
        ("https://untrusted.example", "1"),
        (settings.FRONTEND_ORIGIN, None),
        (settings.FRONTEND_ORIGIN, "0"),
    ],
)
async def test_untrusted_requests_do_not_change_cookie(action, origin, csrf):
    headers = {}
    if origin:
        headers["Origin"] = origin
    if csrf:
        headers["X-Spotzy-CSRF"] = csrf
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url=settings.API_ORIGIN
    ) as client:
        result = await client.post(f"{AUTH_PATH}/{action}", headers=headers)
    assert result.status_code == 403
    assert "set-cookie" not in result.headers


@pytest.mark.anyio
@pytest.mark.parametrize("action", ["refresh", "logout"])
async def test_no_cookie_and_malformed_cookie(action):
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url=settings.API_ORIGIN
    ) as client:
        for cookie in ("", f"{REFRESH_COOKIE}=bad"):
            result = await client.post(
                f"{AUTH_PATH}/{action}",
                headers={
                    "Origin": settings.FRONTEND_ORIGIN,
                    "X-Spotzy-CSRF": "1",
                    "Cookie": cookie,
                },
            )
            assert result.status_code == (401 if action == "refresh" else 204)
            assert "Max-Age=0" in result.headers["set-cookie"]
            assert result.headers["cache-control"] == "no-store"
