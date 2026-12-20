from unittest.mock import MagicMock

import httpx2
import pytest
from fastapi import HTTPException
from limits.storage import MemoryStorage
from limits.strategies import MovingWindowRateLimiter
from pydantic import SecretStr
from starlette.requests import Request

from app.config.settings import settings
from app.main import app
from app.routes.auth import AUTH_PATH
from app.services import email_service, rate_limit
from app.utils.security import generate_opaque_token


@pytest.mark.anyio
@pytest.mark.parametrize(
    "invalid",
    [
        {"role": "ADMIN"},
        {"is_active": True},
        {"email_verified_at": "2025-01-01"},
        {"username": "a@b"},
        {"username": "ab"},
        {"username": "X" * 33},
        {"email": "not-an-email"},
        {"full_name": "   "},
        {"full_name": "a\x00b"},
        {"password": "secret"},
        {"password": " " * 16},
        {"password": "a" * 129},
        {"password": {"value": "private"}},
    ],
)
async def test_invalid_registration_never_echoes_credentials(invalid):
    body = {
        "username": "driver",
        "email": "driver@example.com",
        "password": "a private passphrase",
        "full_name": "Example Name",
    } | invalid
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url=settings.API_ORIGIN
    ) as api:
        result = await api.post(f"{AUTH_PATH}/register", json=body)
    assert result.status_code == 422
    assert all(
        "input" not in error and "ctx" not in error for error in result.json()["detail"]
    )
    assert "private" not in result.text and "secret" not in result.text


@pytest.mark.anyio
async def test_reject_login_without_browser_headers():
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url=settings.API_ORIGIN
    ) as api:
        result = await api.post(
            f"{AUTH_PATH}/login", json={"identifier": "driver", "password": "secret"}
        )
    assert result.status_code == 403
    assert "set-cookie" not in result.headers


def test_smtp_authentication_uses_tls(monkeypatch):
    smtp = MagicMock()
    monkeypatch.setattr(email_service.smtplib, "SMTP", smtp)
    monkeypatch.setattr(settings, "SMTP_USERNAME", "test-sender")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", SecretStr("fake-password"))
    monkeypatch.setattr(settings, "SMTP_STARTTLS", True)
    email_service.send_verification_email("driver@example.com", generate_opaque_token())
    methods = smtp.return_value.__enter__.return_value.method_calls
    assert [call[0] for call in methods] == ["starttls", "login", "send_message"]
    assert methods[0].kwargs["context"].check_hostname


def test_rate_limits_by_ip_and_target(monkeypatch):
    monkeypatch.setattr(
        rate_limit, "_limiter", MovingWindowRateLimiter(MemoryStorage())
    )

    def request(ip):
        return Request(
            {
                "type": "http",
                "scheme": "http",
                "server": ("localhost", 8000),
                "path": "/api/v1/auth/login",
                "headers": [],
                "query_string": b"",
                "client": (ip, 1234),
            }
        )

    rate_limit.check_limit(request("192.0.2.1"), 1, "driver")
    with pytest.raises(HTTPException) as caught:
        rate_limit.check_limit(request("192.0.2.2"), 1, "driver")
    assert caught.value.status_code == 429
    with pytest.raises(HTTPException) as caught:
        rate_limit.check_limit(request("192.0.2.1"), 1, "other")
    assert caught.value.status_code == 429


def test_smtp_check_authenticates_without_sending(monkeypatch, capsys):
    from app.config.check_smtp import main

    smtp = MagicMock()
    monkeypatch.setattr(email_service.smtplib, "SMTP", smtp)
    monkeypatch.setattr(settings, "SMTP_STARTTLS", True)
    monkeypatch.setattr(settings, "SMTP_USERNAME", "test-sender")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", SecretStr("fake-password"))
    transport = smtp.return_value.__enter__.return_value
    transport.noop.return_value = (250, b"OK")
    assert main() == 0
    assert [call[0] for call in transport.method_calls] == ["starttls", "login", "noop"]
    assert "fake-password" not in capsys.readouterr().out


def test_smtp_check_and_delivery_explain_auth_failure_safely(
    monkeypatch, capsys, caplog
):
    from app.config.check_smtp import main

    smtp = MagicMock()
    monkeypatch.setattr(email_service.smtplib, "SMTP", smtp)
    smtp.side_effect = email_service.smtplib.SMTPAuthenticationError(
        535, b"private details"
    )
    assert main() == 1
    email_service.send_verification_email("driver@example.com", generate_opaque_token())
    for output in (capsys.readouterr().out, caplog.text):
        assert "SMTP authentication failed" in output
        assert "private details" not in output and "driver@example.com" not in output
