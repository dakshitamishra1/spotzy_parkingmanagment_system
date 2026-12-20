"""End-to-end password flows using private PostgreSQL and captured SMTP messages."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from limits.storage import MemoryStorage
from limits.strategies import MovingWindowRateLimiter
from pydantic import SecretStr
from sqlalchemy import select

from app.config.settings import settings
from app.models import RefreshToken, Role, TokenPurpose, User, VerificationToken
from app.routes.auth import AUTH_PATH, REFRESH_COOKIE
from app.services import auth_service, email_service, rate_limit
from app.services.token_service import decode_access_token
from app.utils.security import hash_opaque_token, verify_password

PASSWORD = "  Test password 🙌  "


@pytest.fixture(autouse=True)
def mail(monkeypatch):
    smtp = MagicMock()
    monkeypatch.setattr(email_service.smtplib, "SMTP", smtp)
    monkeypatch.setattr(
        rate_limit, "_limiter", MovingWindowRateLimiter(MemoryStorage())
    )
    return smtp.return_value.__enter__.return_value.send_message


@pytest.fixture
def form():
    name = "Test_" + uuid4().hex[:12]
    return {
        "full_name": "  Example Name  ",
        "username": name,
        "email": name + "@Example.com",
        "password": PASSWORD,
    }


def last_token(mail, path="verify-email"):
    message = mail.call_args.args[0]
    link = next(
        line for line in message.get_content().splitlines() if line.startswith("http")
    )
    assert link.startswith(settings.FRONTEND_ORIGIN + f"/{path}#token=")
    return link.split("#token=")[1]


def login(client, identifier, password=PASSWORD):
    return client.post(
        f"{AUTH_PATH}/login", json={"identifier": identifier, "password": password}
    )


def confirm(client, secret):
    return client.post(f"{AUTH_PATH}/verify-email", json={"token": secret})


def test_registration_through_logout(auth_client, form, mail, sessions, caplog):
    response = auth_client.post(f"{AUTH_PATH}/register", json=form)
    assert response.status_code == 202 and not response.cookies
    assert mail.call_args.args[0]["To"] == form["email"].lower()
    raw = last_token(mail)
    with sessions() as db:
        user = db.scalar(select(User).where(User.email == form["email"].lower()))
        uid = user.id
        assert user.full_name == "Example Name"
        assert user.username == form["username"].lower()
        assert user.role == Role.USER and user.email_verified_at is None
        assert user.password_hash.startswith("$argon2id$")
        assert verify_password(PASSWORD, user.password_hash)
        token = db.scalar(
            select(VerificationToken).where(VerificationToken.user_id == uid)
        )
        assert token.token_hash == hash_opaque_token(raw)
        assert (
            token.purpose == TokenPurpose.EMAIL_VERIFICATION and token.used_at is None
        )
        assert (
            db.scalar(select(RefreshToken).where(RefreshToken.user_id == uid)) is None
        )

    assert login(auth_client, form["email"], "wrong").status_code == 401
    pending = login(auth_client, form["email"])
    assert pending.status_code == 403 and not pending.cookies
    verified = confirm(auth_client, raw)
    assert verified.status_code == 200 and not verified.cookies
    assert confirm(auth_client, raw).status_code == 400
    for identifier in (form["username"].upper(), " " + form["email"].upper() + " "):
        result = login(auth_client, identifier)
        assert result.status_code == 200
        assert result.headers["cache-control"] == "no-store"
        assert (
            REFRESH_COOKIE in result.cookies
            and "HttpOnly" in result.headers["set-cookie"]
        )
        claims = decode_access_token(result.json()["access_token"])
        assert claims.sub == uid and claims.role == Role.USER
        for secret in (raw, PASSWORD, result.cookies[REFRESH_COOKIE]):
            assert (
                secret not in response.text + verified.text + result.text + caplog.text
            )
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 200
    assert auth_client.post(f"{AUTH_PATH}/logout").status_code == 204
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 401


def test_duplicates_do_not_replace_account_or_verification(auth_client, form, mail):
    url = f"{AUTH_PATH}/register"
    initial = auth_client.post(url, json=form)
    original = last_token(mail)
    for duplicate in (
        {"email": form["email"].upper(), "username": "Other"},
        {"email": "other@example.com", "username": form["username"].upper()},
    ):
        result = auth_client.post(
            url, json=form | duplicate | {"password": "Different password!"}
        )
        assert result.status_code == initial.status_code == 202
        assert initial.json() == result.json()
    assert mail.call_count == 1
    assert confirm(auth_client, original).status_code == 200
    assert login(auth_client, form["email"]).status_code == 200


def test_resend_replaces_link_without_disclosing_account(auth_client, form, mail):
    auth_client.post(f"{AUTH_PATH}/register", json=form)
    old = last_token(mail)
    url = f"{AUTH_PATH}/resend-verification"
    unknown = auth_client.post(url, json={"email": "nobody@example.com"})
    known = auth_client.post(url, json={"email": form["email"].upper()})
    assert unknown.status_code == known.status_code == 202
    assert unknown.json() == known.json()
    assert mail.call_count == 2
    fresh = last_token(mail)
    assert confirm(auth_client, old).status_code == 400
    assert confirm(auth_client, fresh).status_code == 200


@pytest.mark.parametrize("reason", ["expired", "wrong_purpose", "disabled"])
def test_invalid_verification(auth_client, form, mail, sessions, reason):
    auth_client.post(f"{AUTH_PATH}/register", json=form)
    raw = last_token(mail)
    with sessions.begin() as db:
        token = db.scalar(
            select(VerificationToken).where(
                VerificationToken.token_hash == hash_opaque_token(raw)
            )
        )
        if reason == "expired":
            token.created_at -= timedelta(days=1)
            token.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        elif reason == "wrong_purpose":
            token.purpose = TokenPurpose.PASSWORD_RESET
        else:
            db.get(User, token.user_id).is_active = False
    assert confirm(auth_client, raw).status_code == 400
    with sessions() as db:
        user = db.scalar(select(User).where(User.email == form["email"].lower()))
        assert user.email_verified_at is None
        assert user.is_active == (reason != "disabled")


def test_simultaneous_confirmation_succeeds_once(auth_client, form, mail, sessions):
    auth_client.post(f"{AUTH_PATH}/register", json=form)
    secret = last_token(mail)

    def verify():
        with sessions.begin() as db:
            return auth_service.verify_email(db, SecretStr(secret))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(verify) for _ in range(2)]
        assert sorted(job.result(timeout=10) for job in results) == [False, True]


def test_admin_login_and_generic_failures(auth_client, form, mail, sessions):
    auth_client.post(f"{AUTH_PATH}/register", json=form)
    with sessions.begin() as db:
        user = db.scalar(select(User).where(User.username == form["username"].lower()))
        user.role = Role.ADMIN
        uid = user.id
        db.add(
            User(
                email="google@example.com",
                full_name="Test",
                google_subject=str(uuid4()),
                email_verified_at=datetime.now(UTC),
            )
        )
    assert confirm(auth_client, last_token(mail)).status_code == 200
    success = login(auth_client, form["email"])
    assert decode_access_token(success.json()["access_token"]).role == Role.ADMIN
    bad_password = login(auth_client, form["username"], "wrong")
    with sessions.begin() as db:
        db.get(User, uid).is_active = False
    for rejected in (
        bad_password,
        login(auth_client, form["email"]),
        login(auth_client, "missing"),
        login(auth_client, "google@example.com"),
    ):
        assert rejected.status_code == 401
        assert rejected.json() == {"detail": "Invalid credentials"}
        assert "set-cookie" not in rejected.headers


def test_smtp_failure_keeps_account_recoverable(auth_client, form, mail, caplog):
    mail.side_effect = OSError("sensitive smtp error")
    assert auth_client.post(f"{AUTH_PATH}/register", json=form).status_code == 202
    assert (
        "sensitive smtp error" not in caplog.text
        and last_token(mail) not in caplog.text
    )
    mail.side_effect = None
    response = auth_client.post(
        f"{AUTH_PATH}/resend-verification", json={"email": form["email"]}
    )
    assert response.status_code == 202
    assert confirm(auth_client, last_token(mail)).status_code == 200


@pytest.mark.parametrize(
    ("action", "setting"),
    [
        ("register", "REGISTER_PER_MINUTE"),
        ("login", "LOGIN_PER_MINUTE"),
        ("resend-verification", "RESEND_PER_MINUTE"),
        ("verify-email", "VERIFY_PER_MINUTE"),
        ("forgot-password", "RECOVERY_PER_MINUTE"),
        ("reset-password", "VERIFY_PER_MINUTE"),
    ],
)
def test_limits(auth_client, form, monkeypatch, action, setting):
    monkeypatch.setattr(settings, setting, 1)
    payload = {
        "register": form,
        "login": {"identifier": form["username"], "password": "wrong"},
        "resend-verification": {"email": form["email"]},
        "verify-email": {"token": "wrong"},
        "forgot-password": {"email": form["email"]},
        "reset-password": {"token": "wrong", "new_password": PASSWORD},
    }[action]
    assert auth_client.post(f"{AUTH_PATH}/{action}", json=payload).status_code != 429
    result = auth_client.post(
        f"{AUTH_PATH}/{action}", json=payload, headers={"X-Forwarded-For": "192.0.2.1"}
    )
    assert result.status_code == 429
    assert 0 < int(result.headers["retry-after"]) <= 60


NEW_PASSWORD = "another long passphrase"
FORGOT = f"{AUTH_PATH}/forgot-password"
RESET = f"{AUTH_PATH}/reset-password"
CHANGE = f"{AUTH_PATH}/change-password"


@pytest.fixture
def verified(auth_client, form, mail):
    assert auth_client.post(f"{AUTH_PATH}/register", json=form).status_code == 202
    assert confirm(auth_client, last_token(mail)).status_code == 200
    mail.reset_mock()
    return form["email"]


def reset_link(client, mail, email):
    assert client.post(FORGOT, json={"email": email}).status_code == 202
    assert mail.call_args.args[0]["To"] == email.lower()
    return last_token(mail, "reset-password")


def reset(client, token):
    return client.post(RESET, json={"token": token, "new_password": NEW_PASSWORD})


@pytest.mark.parametrize("mode", ["unknown", "inactive", "unverified", "google"])
def test_forgot_password_private_response(auth_client, verified, sessions, mail, mode):
    eligible = auth_client.post(FORGOT, json={"email": verified})
    assert eligible.status_code == 202 and mail.call_count == 1
    with sessions.begin() as db:
        user = db.scalar(select(User).where(User.email == verified.lower()))
        if mode == "inactive":
            user.is_active = False
        elif mode == "unverified":
            user.email_verified_at = None
        elif mode == "google":
            user.google_subject = str(uuid4())
            user.password_hash = None
        else:
            verified = f"{uuid4()}@example.com"
    other = auth_client.post(FORGOT, json={"email": verified})
    assert other.status_code == eligible.status_code and other.json() == eligible.json()
    assert mail.call_count == 1 and not other.cookies
    assert reset(auth_client, last_token(mail, "reset-password")).status_code == (
        200 if mode == "unknown" else 400
    )


def test_reset_replaces_links_and_revokes_all(
    auth_client, verified, sessions, mail, caplog
):
    first = login(auth_client, verified)
    uid = decode_access_token(first.json()["access_token"]).sub
    second = login(auth_client, verified)
    old = reset_link(auth_client, mail, verified)
    current = reset_link(auth_client, mail, verified.upper())
    with sessions() as db:
        row = db.scalar(
            select(VerificationToken).where(
                VerificationToken.token_hash == hash_opaque_token(current)
            )
        )
        assert row.user_id == uid and row.purpose == TokenPurpose.PASSWORD_RESET
        assert row.used_at is None and row.expires_at > datetime.now(UTC)
    assert reset(auth_client, old).status_code == 400
    assert confirm(auth_client, current).status_code == 400
    bad = auth_client.post(RESET, json={"token": current, "new_password": " " * 16})
    assert bad.status_code == 422 and current not in bad.text
    result = reset(auth_client, current)
    assert result.status_code == 200 and not result.cookies
    assert "access_token" not in result.json()
    assert reset(auth_client, current).status_code == 400
    assert current not in caplog.text and NEW_PASSWORD not in caplog.text
    with sessions() as db:
        rows = db.scalars(select(RefreshToken).where(RefreshToken.user_id == uid)).all()
        assert len(rows) == 2 and all(row.revoked_at for row in rows)
        assert verify_password(NEW_PASSWORD, db.get(User, uid).password_hash)
    assert (
        auth_client.post(
            CHANGE,
            headers={"Authorization": "Bearer " + second.json()["access_token"]},
            json={"current_password": NEW_PASSWORD, "new_password": PASSWORD},
        ).status_code
        == 401
    )
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 401
    assert login(auth_client, verified).status_code == 401
    assert login(auth_client, verified, NEW_PASSWORD).status_code == 200


@pytest.mark.parametrize("mode", ["expired", "wrong_purpose"])
def test_rejected_reset_does_not_change_credentials(
    auth_client, verified, sessions, mail, mode
):
    raw = reset_link(auth_client, mail, verified)
    with sessions.begin() as db:
        row = db.scalar(
            select(VerificationToken).where(
                VerificationToken.token_hash == hash_opaque_token(raw)
            )
        )
        if mode == "expired":
            row.created_at -= timedelta(days=1)
            row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        else:
            row.purpose = TokenPurpose.EMAIL_VERIFICATION
    assert reset(auth_client, raw).status_code == 400
    assert login(auth_client, verified).status_code == 200


def test_reset_transaction_rollback_and_single_use(
    auth_client, verified, sessions, mail, monkeypatch
):
    login(auth_client, verified)
    secret = SecretStr(reset_link(auth_client, mail, verified))

    def consume():
        with sessions.begin() as db:
            return auth_service.reset_password(db, secret, SecretStr(NEW_PASSWORD))

    def fail_revocation(*args):
        raise RuntimeError("simulate revocation failure")

    with monkeypatch.context() as patch:
        patch.setattr(auth_service, "revoke_all_sessions", fail_revocation)
        with pytest.raises(RuntimeError):
            consume()
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 200
    assert login(auth_client, verified).status_code == 200
    with ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(consume) for _ in range(2)]
        assert sorted(attempt.result(timeout=10) for attempt in attempts) == [
            False,
            True,
        ]


def test_change_requires_current_credentials_and_keeps_one_session(
    auth_client, verified, sessions, mail
):
    first = login(auth_client, verified).json()["access_token"]
    second = login(auth_client, verified).json()["access_token"]
    active = decode_access_token(second)
    token = reset_link(auth_client, mail, verified)
    data = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    assert auth_client.post(CHANGE, json=data).status_code == 401
    auth_client.headers["Authorization"] = "Bearer " + first
    assert auth_client.post(CHANGE, json=data).status_code == 401
    auth_client.headers["Authorization"] = "Bearer " + second
    assert (
        auth_client.post(CHANGE, json=data, headers={"X-Spotzy-CSRF": "0"}).status_code
        == 403
    )
    assert (
        auth_client.post(CHANGE, json=data | {"current_password": "wrong"}).status_code
        == 403
    )
    assert (
        auth_client.post(CHANGE, json=data | {"new_password": "short"}).status_code
        == 422
    )
    assert auth_client.post(CHANGE, json=data).status_code == 200
    with sessions() as db:
        remaining = db.scalars(
            select(RefreshToken.family_id).where(
                RefreshToken.user_id == active.sub, RefreshToken.revoked_at.is_(None)
            )
        ).all()
        assert remaining == [active.sid]
    assert reset(auth_client, token).status_code == 400
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 200
    assert login(auth_client, verified).status_code == 401
    assert login(auth_client, verified, NEW_PASSWORD).status_code == 200


@pytest.mark.parametrize("pending", [True, False])
def test_optional_verification_preserves_email_status(
    auth_client, form, mail, sessions, monkeypatch, pending
):
    register = f"{AUTH_PATH}/register"
    resend = f"{AUTH_PATH}/resend-verification"
    email = form["email"]
    if pending:
        initial = auth_client.post(register, json=form)
        assert initial.json()["verification_required"] is True
        mail.reset_mock()

    monkeypatch.setattr(settings, "REQUIRE_EMAIL_VERIFICATION", False)
    response = auth_client.post(register, json=form)
    assert response.status_code == 202
    assert response.json()["verification_required"] is False
    assert auth_client.post(resend, json={"email": email}).json() == response.json()
    assert auth_client.post(FORGOT, json={"email": email}).status_code == 202
    mail.assert_not_called()

    result = login(auth_client, email)
    assert result.status_code == 200
    access = result.json()["access_token"]
    headers = {"Authorization": "Bearer " + access}
    uid = decode_access_token(access).sub
    assert auth_client.get(f"{AUTH_PATH}/me", headers=headers).status_code == 200
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 200
    assert (
        auth_client.post(
            CHANGE,
            headers=headers,
            json={
                "current_password": PASSWORD,
                "new_password": NEW_PASSWORD,
            },
        ).status_code
        == 200
    )
    with sessions() as db:
        assert db.get(User, uid).email_verified_at is None
        tokens = db.scalars(
            select(VerificationToken).where(VerificationToken.user_id == uid)
        ).all()
        assert len(tokens) == int(pending)

    monkeypatch.setattr(settings, "REQUIRE_EMAIL_VERIFICATION", True)
    assert auth_client.get(f"{AUTH_PATH}/me", headers=headers).status_code == 401
    assert auth_client.post(f"{AUTH_PATH}/refresh").status_code == 401
    assert login(auth_client, email, NEW_PASSWORD).status_code == 403
    auth_client.post(resend, json={"email": email})
    assert confirm(auth_client, last_token(mail)).status_code == 200
    assert login(auth_client, email, NEW_PASSWORD).status_code == 200


def test_optional_verification_still_requires_active_account_and_correct_password(
    auth_client, form, mail, sessions, monkeypatch
):
    monkeypatch.setattr(settings, "REQUIRE_EMAIL_VERIFICATION", False)
    auth_client.post(f"{AUTH_PATH}/register", json=form)
    assert login(auth_client, form["email"], "wrong").status_code == 401
    with sessions.begin() as db:
        user = db.scalar(select(User).where(User.email == form["email"].lower()))
        user.is_active = False
    assert login(auth_client, form["email"]).status_code == 401
    mail.assert_not_called()
