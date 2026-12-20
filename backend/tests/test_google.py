"""Google sign-in with local signing keys, simulated HTTPS and isolated PostgreSQL."""

from datetime import UTC, datetime
from time import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select

from app.config.settings import settings
from app.models import RefreshToken, Role, User
from app.routes.auth import (
    AUTH_PATH,
    GOOGLE_CALLBACK,
    GOOGLE_COOKIE,
    PROOF_COOKIE,
    REFRESH_COOKIE,
)
from app.services import google_service as google
from app.services.token_service import create_session, decode_access_token
from app.utils.security import hash_password, verify_password

START = f"{AUTH_PATH}/google"


@pytest.mark.parametrize(
    "invalid",
    [
        {"iss": "https://other.example"},
        {"aud": "other"},
        {"azp": "other"},
        {"exp": 0},
        {"iat": 2**40},
        {"email_verified": False},
        {"email_verified": "false"},
        {"nonce": "incorrect"},
        {"nonce": None},
        {"sub": ""},
        {"email": "malformed"},
    ],
)
def test_reject_invalid_signed_claims(provider, invalid):
    url, cookie = google.start_authorization()
    state = provider.prepare(url)
    provider.claims.update(invalid)
    with pytest.raises(google.GoogleSignInError):
        google.exchange_code(
            google.consume_attempt(state, cookie.get_secret_value()), "test-code"
        )


@pytest.mark.parametrize(
    "failure", ["unknown_key", "signature", "missing_id_token", "denied", "timeout"]
)
def test_reject_failed_exchange_or_verification(provider, failure):
    url, cookie = google.start_authorization()
    state = provider.prepare(url)
    if failure == "signature":
        provider.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if failure == "unknown_key":
        provider.kid = "other-key"
    provider.error = failure
    expected = (
        google.GoogleUnavailable if failure == "timeout" else google.GoogleSignInError
    )
    with pytest.raises(expected):
        google.exchange_code(
            google.consume_attempt(state, cookie.get_secret_value()), "test-code"
        )
    with pytest.raises(google.GoogleSignInError):
        google.exchange_code(
            google.consume_attempt(state, cookie.get_secret_value()), "test-code"
        )
    assert provider.calls == 1


def test_state_requires_original_browser_and_expires(provider, monkeypatch):
    monkeypatch.setattr(google, "monotonic", lambda: 0)
    url, cookie = google.start_authorization()
    state = provider.prepare(url)
    with pytest.raises(google.GoogleSignInError):
        google.consume_attempt(state, "a" * 43)
    monkeypatch.setattr(google, "monotonic", lambda: settings.OAUTH_STATE_MINUTES * 60)
    with pytest.raises(google.GoogleSignInError):
        google.exchange_code(
            google.consume_attempt(state, cookie.get_secret_value()), "test-code"
        )
    assert provider.calls == 0


def begin(client, provider):
    response = client.get(
        START, params={"next": "https://untrusted.example"}, follow_redirects=False
    )
    assert response.status_code == 302
    assert response.headers["cache-control"] == "no-store"
    cookie = response.headers["set-cookie"]
    assert (
        "HttpOnly" in cookie
        and "SameSite=lax" in cookie
        and f"Path={GOOGLE_CALLBACK}" in cookie
    )
    return provider.prepare(response.headers["location"])


def callback(client, state, **params):
    return client.get(
        GOOGLE_CALLBACK,
        params={"state": state, "code": "test-code", **params},
        follow_redirects=False,
    )


def test_new_account_browser_round_trip_and_replay(auth_client, sessions, provider):
    provider.claims["role"] = "ADMIN"
    state = begin(auth_client, provider)
    browser = auth_client.cookies[GOOGLE_COOKIE]
    response = callback(auth_client, state, next="https://untrusted.example")
    assert response.status_code == 303
    assert (
        response.headers["location"]
        == settings.FRONTEND_ORIGIN + "/auth/google/complete"
    )
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.cookies[REFRESH_COOKIE] != "google-token"
    assert GOOGLE_COOKIE not in auth_client.cookies
    assert "google-token" not in str(response.headers)
    refreshed = auth_client.post(f"{AUTH_PATH}/refresh")
    assert refreshed.status_code == 200
    access = refreshed.json()["access_token"]
    profile = auth_client.get(
        f"{AUTH_PATH}/me", headers={"Authorization": f"Bearer {access}"}
    ).json()
    assert profile["role"] == "USER" and profile["username"] is None
    assert profile["google_linked"] and not profile["has_password"]
    assert profile["email"] == provider.claims["email"].lower()
    assert profile["full_name"] == provider.claims["name"]
    replay = auth_client.get(
        GOOGLE_CALLBACK,
        params={"state": state, "code": "test-code"},
        headers={"Cookie": f"{GOOGLE_COOKIE}={browser}"},
        follow_redirects=False,
    )
    assert replay.headers["location"].endswith("error=google_sign_in_failed")
    assert REFRESH_COOKIE not in replay.cookies and provider.calls == 1
    with sessions() as db:
        user = db.scalar(
            select(User).where(User.google_subject == provider.claims["sub"])
        )
        assert user.email_verified_at and user.last_login_at
        assert user.id == decode_access_token(access).sub


@pytest.mark.parametrize("mode", ["admin", "inactive", "unverified", "collision"])
def test_existing_account_rules(auth_client, sessions, provider, mode):
    email = (
        provider.claims["email"].lower()
        if mode == "collision"
        else f"{uuid4()}@example.com"
    )
    with sessions.begin() as db:
        user = User(
            email=email,
            full_name="Original",
            username=uuid4().hex,
            password_hash="existing-hash",
            google_subject=None if mode == "collision" else provider.claims["sub"],
            email_verified_at=None if mode == "unverified" else datetime.now(UTC),
            role=Role.ADMIN,
            is_active=mode != "inactive",
        )
        db.add(user)
        db.flush()
        uid = user.id
    result = callback(auth_client, begin(auth_client, provider))
    assert result.status_code == 303
    if mode == "admin":
        refreshed = auth_client.post(f"{AUTH_PATH}/refresh")
        claims = decode_access_token(refreshed.json()["access_token"])
        assert claims.role == Role.ADMIN and claims.sub == uid
    else:
        error = (
            "google_link_required" if mode == "collision" else "google_sign_in_failed"
        )
        assert (
            result.headers["location"]
            == settings.FRONTEND_ORIGIN + "/login?error=" + error
        )
        assert REFRESH_COOKIE not in result.cookies
    with sessions() as db:
        user = db.get(User, uid)
        assert user.email == email and user.role == Role.ADMIN
        assert user.password_hash == "existing-hash" and user.full_name == "Original"
        if mode == "collision":
            assert user.google_subject is None
        if mode != "admin":
            assert (
                db.scalar(select(RefreshToken).where(RefreshToken.user_id == uid))
                is None
            )


def test_callback_rejects_provider_denial_and_invalid_state(auth_client, provider):
    for params in ({"error": "access_denied"}, {"state": "wrong"}, {"code": ""}):
        state = begin(auth_client, provider)
        response = auth_client.get(
            GOOGLE_CALLBACK,
            params={"code": "test-code", "state": state, **params},
            follow_redirects=False,
        )
        assert response.headers["location"].endswith("error=google_sign_in_failed")
        assert REFRESH_COOKIE not in response.cookies
    assert provider.calls == 0


def test_disabled_google_and_rate_limit(auth_client, provider, monkeypatch):
    monkeypatch.setattr(settings, "GOOGLE_CLIENT_ID", None)
    monkeypatch.setattr(settings, "LOGIN_PER_MINUTE", 1)
    assert auth_client.get(START).status_code == 503
    assert auth_client.get(START).status_code == 429


PASSWORD = "a test passphrase 123"
SET_PASSWORD = f"{AUTH_PATH}/set-password"


def signed_in(client, sessions, provider, *, password=False, username=None):
    with sessions.begin() as db:
        user = User(
            full_name="Original Admin",
            email=f"{uuid4()}@example.com",
            email_verified_at=datetime.now(UTC),
            google_subject=None if password else provider.claims["sub"],
            username=uuid4().hex if password else username,
            password_hash=hash_password(PASSWORD) if password else None,
            role=Role.ADMIN,
        )
        db.add(user)
        db.flush()
        tokens = create_session(db, user.id)
        uid = user.id
    client.cookies.set(
        REFRESH_COOKIE,
        tokens.refresh_token.get_secret_value(),
        path=AUTH_PATH,
        domain="testserver.local",
    )
    client.headers["Authorization"] = "Bearer " + tokens.access_token.get_secret_value()
    return uid


def start_action(client, provider, *, link=False):
    if link:
        response = client.post(f"{START}/link", json={"current_password": PASSWORD})
    else:
        response = client.post(f"{START}/reauthenticate")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    url = response.json()["authorization_url"]
    query = parse_qs(urlsplit(url).query)
    if not link:
        assert query["max_age"] == ["0"] and "auth_time" in query["claims"][0]
        provider.claims["auth_time"] = int(time())
    return provider.prepare(url)


def test_link_preserves_account_and_session_after_rotation(
    auth_client, sessions, provider
):
    uid = signed_in(auth_client, sessions, provider, password=True)
    original = auth_client.get(f"{AUTH_PATH}/me").json()
    url = f"{START}/link"
    assert auth_client.post(url, json={"current_password": "wrong"}).status_code == 403
    assert GOOGLE_COOKIE not in auth_client.cookies
    state = start_action(auth_client, provider, link=True)
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 200
    response = callback(auth_client, state, action="login")
    assert (
        response.headers["location"]
        == settings.FRONTEND_ORIGIN + "/settings?google=linked"
    )
    assert (
        REFRESH_COOKIE not in response.cookies and PROOF_COOKIE not in response.cookies
    )
    assert auth_client.get(f"{AUTH_PATH}/me").json() == original | {
        "google_linked": True
    }
    assert auth_client.post(url, json={"current_password": PASSWORD}).status_code == 409
    assert auth_client.post(f"{START}/reauthenticate").status_code == 409
    with sessions() as db:
        user = db.get(User, uid)
        assert user.google_subject == provider.claims["sub"]
        assert user.role == Role.ADMIN and verify_password(PASSWORD, user.password_hash)
    callback(auth_client, begin(auth_client, provider))
    refreshed = auth_client.post(f"{AUTH_PATH}/refresh").json()
    assert decode_access_token(refreshed["access_token"]).sub == uid


@pytest.mark.parametrize(
    "failure", ["owned", "logout", "switched", "changed", "denied"]
)
def test_link_fails_without_mutation(auth_client, sessions, provider, failure):
    uid = signed_in(auth_client, sessions, provider, password=True)
    state = start_action(auth_client, provider, link=True)
    if failure == "owned":
        with sessions.begin() as db:
            db.add(
                User(
                    full_name="Owner",
                    email=f"{uuid4()}@example.com",
                    google_subject=provider.claims["sub"],
                )
            )
    elif failure == "logout":
        auth_client.post(f"{AUTH_PATH}/logout")
    elif failure == "switched":
        signed_in(auth_client, sessions, provider, password=True)
    elif failure == "changed":
        assert (
            auth_client.post(
                f"{AUTH_PATH}/change-password",
                json={"current_password": PASSWORD, "new_password": PASSWORD + "!"},
            ).status_code
            == 200
        )
    elif failure == "denied":
        provider.error = "denied"
    response = callback(auth_client, state)
    assert response.headers["location"].endswith("/settings?error=google_action_failed")
    assert REFRESH_COOKIE not in response.cookies
    with sessions() as db:
        assert db.get(User, uid).google_subject is None


@pytest.mark.parametrize("existing", [False, True])
def test_first_password_requires_same_google_and_preserves_account(
    auth_client, sessions, provider, existing
):
    name = uuid4().hex
    uid = signed_in(
        auth_client, sessions, provider, username=name if existing else None
    )
    data = {"new_password": PASSWORD}
    if not existing:
        data["username"] = name.upper()
    assert auth_client.post(SET_PASSWORD, json=data).status_code == 403
    response = callback(auth_client, start_action(auth_client, provider))
    assert (
        response.headers["location"]
        == settings.FRONTEND_ORIGIN + "/settings?google=reauthenticated"
    )
    proof = response.cookies[PROOF_COOKIE]
    assert (
        proof not in response.headers["location"]
        and REFRESH_COOKIE not in response.cookies
    )
    header = next(
        h for h in response.headers.get_list("set-cookie") if h.startswith(PROOF_COOKIE)
    )
    assert "HttpOnly" in header and f"Path={SET_PASSWORD}" in header
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 200
    assert auth_client.post(SET_PASSWORD, json=data).status_code == 200
    assert PROOF_COOKIE not in auth_client.cookies
    assert auth_client.post(SET_PASSWORD, json=data).status_code == 409
    with sessions() as db:
        user = db.get(User, uid)
        assert user.username == name and user.role == Role.ADMIN
        assert user.google_subject == provider.claims["sub"]
        assert verify_password(PASSWORD, user.password_hash)
    login = auth_client.post(
        f"{AUTH_PATH}/login", json={"identifier": name, "password": PASSWORD}
    )
    assert decode_access_token(login.json()["access_token"]).sub == uid


@pytest.mark.parametrize("failure", ["missing", "old", "future", "other", "logout"])
def test_reauthentication_rejects_invalid_identity_or_session(
    auth_client, sessions, provider, failure
):
    signed_in(auth_client, sessions, provider)
    state = start_action(auth_client, provider)
    if failure == "missing":
        del provider.claims["auth_time"]
    elif failure == "old":
        provider.claims["auth_time"] -= 600
    elif failure == "future":
        provider.claims["auth_time"] += 600
    elif failure == "other":
        provider.claims["sub"] = str(uuid4())
    elif failure == "logout":
        auth_client.post(f"{AUTH_PATH}/logout")
    response = callback(auth_client, state)
    assert response.headers["location"].endswith("/settings?error=google_action_failed")
    assert (
        PROOF_COOKIE not in auth_client.cookies
        and REFRESH_COOKIE not in response.cookies
    )


@pytest.mark.parametrize(
    "failure", ["expired", "family", "missing", "duplicate", "rename"]
)
def test_proof_scope_and_username_rules(
    auth_client, sessions, provider, failure, monkeypatch
):
    uid = signed_in(
        auth_client,
        sessions,
        provider,
        username=uuid4().hex if failure == "rename" else None,
    )
    callback(auth_client, start_action(auth_client, provider))
    name = uuid4().hex
    data = {"new_password": PASSWORD, "username": name}
    status = 403
    if failure == "expired":
        deadline = google.monotonic() + settings.OAUTH_STATE_MINUTES * 60 + 1
        monkeypatch.setattr(google, "monotonic", lambda: deadline)
    elif failure == "family":
        with sessions.begin() as db:
            other = create_session(db, uid)
        auth_client.cookies.set(
            REFRESH_COOKIE,
            other.refresh_token.get_secret_value(),
            path=AUTH_PATH,
            domain="testserver.local",
        )
        auth_client.headers["Authorization"] = (
            "Bearer " + other.access_token.get_secret_value()
        )
    elif failure == "duplicate":
        status = 409
        with sessions.begin() as db:
            db.add(
                User(
                    full_name="Existing",
                    username=name.upper(),
                    email=f"{uuid4()}@example.com",
                    google_subject=str(uuid4()),
                )
            )
    else:
        status = 400
        if failure == "missing":
            del data["username"]
    assert auth_client.post(SET_PASSWORD, json=data).status_code == status
    # A failed submission cannot reuse an already consumed proof.
    data["username"] = uuid4().hex
    assert auth_client.post(SET_PASSWORD, json=data).status_code == 403
    with sessions() as db:
        assert db.get(User, uid).password_hash is None
