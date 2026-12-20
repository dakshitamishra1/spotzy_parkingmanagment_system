"""Exercise session transactions on a private PostgreSQL instance, never the app DB."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models import RefreshToken, Role, User
from app.routes.auth import AUTH_PATH, REFRESH_COOKIE
from app.services.token_service import (
    create_session,
    decode_access_token,
    revoke_all_sessions,
    rotate_session,
)
from app.utils.security import hash_opaque_token


def add_user(sessions):
    with sessions.begin() as db:
        user = User(
            email=f"{uuid4()}@example.com",
            full_name="Test",
            google_subject=str(uuid4()),
            email_verified_at=datetime.now(UTC),
        )
        db.add(user)
        db.flush()
        return user.id


@pytest.fixture
def account(sessions):
    return add_user(sessions)


@pytest.fixture
def client(auth_client):
    return auth_client


def start(sessions, account):
    with sessions.begin() as db:
        tokens = create_session(db, account)
        assert tokens is not None
        return tokens


def post(client, action, secret):
    return client.post(
        f"{AUTH_PATH}/{action}", headers={"Cookie": f"{REFRESH_COOKIE}={secret}"}
    )


def test_rotation_replay_and_device_isolation(sessions, account, client, caplog):
    first = start(sessions, account)
    other = start(sessions, account)
    raw = first.refresh_token.get_secret_value()
    with sessions.begin() as db:
        db.get(User, account).role = Role.ADMIN
    response = post(client, "refresh", raw)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert set(response.json()) == {"access_token", "token_type"}
    assert response.json()["token_type"] == "bearer"
    claims = decode_access_token(response.json()["access_token"])
    assert claims.sub == account and claims.role == Role.ADMIN
    new = response.cookies[REFRESH_COOKIE]
    assert new != raw and new not in response.text
    with sessions() as db:
        old = db.scalar(
            select(RefreshToken).where(
                RefreshToken.token_hash == hash_opaque_token(raw)
            )
        )
        replacement = db.get(RefreshToken, old.replaced_by)
        assert old.revoked_at is not None
        assert old.family_id == replacement.family_id == claims.sid
        assert replacement.token_hash == hash_opaque_token(new)
        assert replacement.expires_at == old.expires_at == first.refresh_expires_at

    # Replaying a grandparent must revoke even the newest descendant.
    latest = post(client, "refresh", new).cookies[REFRESH_COOKIE]
    rejected = post(client, "refresh", raw)
    assert rejected.status_code == 401
    assert "Max-Age=0" in rejected.headers["set-cookie"]
    assert post(client, "refresh", latest).status_code == 401
    assert (
        post(client, "refresh", other.refresh_token.get_secret_value()).status_code
        == 200
    )
    assert raw not in caplog.text and hash_opaque_token(raw) not in caplog.text


def test_logout_only_ends_current_family(sessions, account, client):
    raw = start(sessions, account).refresh_token.get_secret_value()
    other = start(sessions, account).refresh_token.get_secret_value()
    for _ in range(2):
        response = post(client, "logout", raw)
        assert response.status_code == 204 and not response.content
        assert "Max-Age=0" in response.headers["set-cookie"]
    assert post(client, "refresh", raw).status_code == 401
    assert post(client, "refresh", other).status_code == 200


def test_revoke_all_is_scoped_to_account(sessions, account):
    first, second = start(sessions, account), start(sessions, account)
    unrelated = start(sessions, add_user(sessions))
    with sessions.begin() as db:
        revoke_all_sessions(db, account)
    for tokens in (first, second):
        with sessions.begin() as db:
            assert rotate_session(db, tokens.refresh_token.get_secret_value()) is None
    with sessions.begin() as db:
        assert (
            rotate_session(db, unrelated.refresh_token.get_secret_value()) is not None
        )


def test_failed_delivery_rolls_back_rotation(sessions, account, client, monkeypatch):
    raw = start(sessions, account).refresh_token.get_secret_value()

    def fail(*args):
        raise RuntimeError("Cookie formatting failed")

    with monkeypatch.context() as patch:
        patch.setattr("app.routes.auth.set_refresh_cookie", fail)
        with pytest.raises(RuntimeError, match="Cookie formatting failed"):
            post(client, "refresh", raw)
    assert post(client, "refresh", raw).status_code == 200


@pytest.mark.parametrize("reason", ["inactive", "unverified", "expired"])
def test_ineligible_refresh(sessions, account, client, reason):
    raw = start(sessions, account).refresh_token.get_secret_value()
    with sessions.begin() as db:
        if reason == "expired":
            row = db.scalar(select(RefreshToken).where(RefreshToken.user_id == account))
            row.created_at -= timedelta(days=2)
            row.expires_at = datetime.now(UTC) - timedelta(days=1)
        else:
            user = db.get(User, account)
            if reason == "inactive":
                user.is_active = False
            else:
                user.email_verified_at = None
            db.flush()
            assert create_session(db, account) is None
    assert post(client, "refresh", raw).status_code == 401


def test_concurrent_refresh_serializes_then_revokes(sessions, account):
    raw = start(sessions, account).refresh_token.get_secret_value()
    barrier = Barrier(2, timeout=5)

    def refresh():
        with sessions.begin() as db:
            db.connection()
            barrier.wait()
            return rotate_session(db, raw)

    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(refresh) for _ in range(2)]
        results = [future.result(timeout=10) for future in attempts]
    assert results.count(None) == 1
    with sessions() as db:
        rows = db.scalars(
            select(RefreshToken).where(RefreshToken.user_id == account)
        ).all()
        assert len(rows) == 2
        assert all(row.revoked_at is not None for row in rows)
