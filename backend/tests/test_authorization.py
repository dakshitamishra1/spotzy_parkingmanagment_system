"""Authorization through the real API with disposable accounts and sessions."""

from datetime import UTC, datetime
from uuid import uuid4

import jwt
import pytest
from sqlalchemy import select

from app.config.settings import JWT_ALGORITHM, settings
from app.main import app
from app.models import Role, User
from app.routes.auth import AUTH_PATH, REFRESH_COOKIE
from app.services.token_service import create_session, decode_access_token

ME = f"{AUTH_PATH}/me"
LOGOUT_ALL = f"{AUTH_PATH}/logout-all"
DASHBOARD = "/api/v1/admin/dashboard"
PROTECTED = [("GET", ME), ("POST", LOGOUT_ALL), ("GET", DASHBOARD)]


def add_account(sessions, role=Role.USER):
    with sessions.begin() as db:
        user = User(
            email=f"{uuid4()}@example.com",
            full_name="Test Driver",
            email_verified_at=datetime.now(UTC),
            google_subject=str(uuid4()),
            role=role,
        )
        db.add(user)
        db.flush()
        return user.id


def sign_in(sessions, user_id):
    with sessions.begin() as db:
        tokens = create_session(db, user_id)
        assert tokens is not None
        return tokens


def bearer(tokens):
    return {"Authorization": f"Bearer {tokens.access_token.get_secret_value()}"}


@pytest.mark.parametrize(("method", "path"), PROTECTED)
def test_requires_one_valid_access_token(auth_client, sessions, method, path):
    tokens = sign_in(sessions, add_account(sessions, Role.ADMIN))
    token = tokens.access_token.get_secret_value()
    claims = decode_access_token(token).model_dump(mode="json")
    expired = jwt.encode(
        claims | {"iat": 1, "exp": 901},
        settings.JWT_SECRET.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )
    for headers in (
        {},
        {"Cookie": f"{REFRESH_COOKIE}={tokens.refresh_token.get_secret_value()}"},
        {"Authorization": f"Basic {token}"},
        {"Authorization": "Bearer invalid"},
        {"Authorization": f"Bearer {token}invalid"},
        {"Authorization": f"Bearer {expired}"},
        [("Authorization", f"Bearer {token}"), ("Authorization", f"Bearer {token}")],
    ):
        response = auth_client.request(method, path, headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert "set-cookie" not in response.headers
        assert token not in response.text


def test_profile_only_exposes_public_fields(auth_client, sessions):
    uid = add_account(sessions)
    headers = bearer(sign_in(sessions, uid))
    with sessions() as db:
        email = db.get(User, uid).email
    result = auth_client.get(ME, headers=headers)
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    assert result.json() == {
        "id": str(uid),
        "email": email,
        "full_name": "Test Driver",
        "username": None,
        "role": "USER",
        "google_linked": True,
        "has_password": False,
    }
    with sessions.begin() as db:
        user = db.get(User, uid)
        user.username = uuid4().hex
        user.password_hash = "private-hash"
    profile = auth_client.get(ME, headers=headers).json()
    assert profile["google_linked"] and profile["has_password"]
    assert "password_hash" not in profile and "google_subject" not in profile


def test_admin_permission_uses_database_even_with_stale_token(auth_client, sessions):
    uid = add_account(sessions)
    user_headers = bearer(sign_in(sessions, uid))
    denied = auth_client.get(
        DASHBOARD, headers={**user_headers, "X-Role": "ADMIN"}, params={"role": "ADMIN"}
    )
    assert denied.status_code == 403
    with sessions.begin() as db:
        db.get(User, uid).role = Role.ADMIN

    assert auth_client.get(ME, headers=user_headers).json()["role"] == "ADMIN"
    result = auth_client.get(DASHBOARD, headers=user_headers)
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    with sessions() as db:
        accounts = db.scalars(select(User)).all()
        assert result.json() == {
            "total_users": len(accounts),
            "verified_users": sum(u.email_verified_at is not None for u in accounts),
            "admins": sum(u.role == Role.ADMIN for u in accounts),
        }
    admin_headers = bearer(sign_in(sessions, uid))
    with sessions.begin() as db:
        db.get(User, uid).role = Role.USER
    assert auth_client.get(DASHBOARD, headers=admin_headers).status_code == 403
    assert auth_client.get(ME, headers=admin_headers).json()["role"] == "USER"


@pytest.mark.parametrize("change", ["disabled", "unverified", "deleted"])
def test_ineligible_account_loses_access_immediately(auth_client, sessions, change):
    uid = add_account(sessions, Role.ADMIN)
    headers = bearer(sign_in(sessions, uid))
    with sessions.begin() as db:
        user = db.get(User, uid)
        if change == "deleted":
            db.delete(user)
        elif change == "disabled":
            user.is_active = False
        else:
            user.email_verified_at = None
    for method, path in PROTECTED:
        assert auth_client.request(method, path, headers=headers).status_code == 401


def test_logout_all_revokes_only_bearer_account(auth_client, sessions):
    uid = add_account(sessions)
    first = sign_in(sessions, uid)
    second = sign_in(sessions, uid)
    other_id = add_account(sessions)
    unrelated = sign_in(sessions, other_id)
    headers = bearer(first)
    for bad in ({"Origin": "https://untrusted.example"}, {"X-Spotzy-CSRF": "0"}):
        rejected = auth_client.post(LOGOUT_ALL, headers=headers | bad)
        assert rejected.status_code == 403
        assert "set-cookie" not in rejected.headers

    def refresh(tokens):
        return auth_client.post(
            f"{AUTH_PATH}/refresh",
            headers={
                "Cookie": f"{REFRESH_COOKIE}={tokens.refresh_token.get_secret_value()}"
            },
        )

    rotated = refresh(first)
    assert rotated.status_code == 200
    response = auth_client.post(
        LOGOUT_ALL, headers=headers, json={"user_id": str(other_id)}
    )
    assert response.status_code == 204 and not response.content
    assert "Max-Age=0" in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"
    assert (
        auth_client.post(
            f"{AUTH_PATH}/refresh",
            headers={"Cookie": f"{REFRESH_COOKIE}={rotated.cookies[REFRESH_COOKIE]}"},
        ).status_code
        == 401
    )
    assert refresh(second).status_code == 401
    assert refresh(unrelated).status_code == 200
    # Access JWTs retain their original short lifetime after logout.
    assert auth_client.get(ME, headers=headers).status_code == 200


def test_openapi_documents_bearer_authentication():
    schema = app.openapi()
    for method, path in PROTECTED:
        operation = schema["paths"][path][method.lower()]
        assert operation["security"] == [{"HTTPBearer": []}]
        assert "401" in operation["responses"]
    assert "403" in schema["paths"][DASHBOARD]["get"]["responses"]
