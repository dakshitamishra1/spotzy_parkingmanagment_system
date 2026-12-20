"""Exercise the React forms over loopback HTTP with real API transactions."""

import os
import shutil
import socket
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep
from unittest.mock import MagicMock
from urllib.parse import urlsplit

import pytest
import uvicorn
from sqlalchemy import select

from app.config.settings import BACKEND_DIR, settings
from app.models import RefreshToken, Role, User
from app.services import email_service, google_service
from app.utils.security import hash_password, verify_password

FRONTEND = BACKEND_DIR.parent / "frontend"


@pytest.fixture
def live_api(isolated_app, monkeypatch):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://localhost:{sock.getsockname()[1]}"
        monkeypatch.setattr(settings, "API_ORIGIN", origin)
        server = uvicorn.Server(
            uvicorn.Config(
                isolated_app,
                access_log=False,
                log_config=None,
                proxy_headers=False,
                ws="none",
                timeout_keep_alive=1,
            )
        )
        worker = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            deadline = monotonic() + 10
            while not server.started:
                if not worker.is_alive() or monotonic() > deadline:
                    pytest.fail("The isolated API failed to start")
                sleep(0.02)
            yield origin
        finally:
            server.should_exit = True
            worker.join(timeout=10)
            assert not worker.is_alive()


def test_react_authentication(live_api, sessions, provider, monkeypatch):
    node = shutil.which("node")
    runner = FRONTEND / "node_modules/vitest/vitest.mjs"
    if not node or not runner.is_file():
        pytest.skip("Install Node and run npm ci in frontend to include React checks")

    start = google_service.start_authorization

    def prepare_google(action=None):
        url, browser = start(action)
        provider.prepare(url)
        return url, browser

    monkeypatch.setattr(google_service, "start_authorization", prepare_google)
    with sessions.begin() as db:
        db.add(
            User(
                full_name="Integration Admin",
                username="integration_admin",
                email="integration_admin@example.com",
                role=Role.ADMIN,
                password_hash=hash_password("Integration admin password"),
                email_verified_at=datetime.now(UTC),
            )
        )

    # Capture only test messages inside a private temporary directory. No mail
    # endpoints or test-only routes are added to the application.
    with TemporaryDirectory(prefix="spotzy-inbox-") as inbox:

        def deliver(message):
            assert message["To"] == "integration_driver@example.com"
            link = next(
                line
                for line in message.get_content().splitlines()
                if line.startswith(settings.FRONTEND_ORIGIN + "/")
            )
            parts = urlsplit(link)
            assert parts.path in ("/verify-email", "/reset-password")
            assert not parts.query and parts.fragment.startswith("token=")
            temp = Path(inbox) / "incoming"
            temp.write_text(parts.path + "#" + parts.fragment)
            temp.replace(Path(inbox) / parts.path[1:])

        smtp = MagicMock()
        smtp.return_value.__enter__.return_value.send_message.side_effect = deliver
        monkeypatch.setattr(email_service.smtplib, "SMTP", smtp)
        subprocess.run(
            [
                node,
                "--dns-result-order=ipv4first",
                runner,
                "run",
                "--config",
                "integration.config.js",
            ],
            cwd=FRONTEND,
            env={**os.environ, "VITE_API_ORIGIN": live_api, "SPOTZY_TEST_INBOX": inbox},
            timeout=75,
            check=True,
        )
        assert smtp.call_count == 2
    assert provider.calls == 2
    with sessions() as db:
        driver = db.scalar(select(User).where(User.username == "integration_driver"))
        assert driver.email_verified_at and driver.role == Role.USER
        assert verify_password("Recovered driver password", driver.password_hash)
        google = db.scalar(
            select(User).where(User.google_subject == provider.claims["sub"])
        )
        assert google and google.id != driver.id and google.role == Role.USER
        assert (
            db.scalar(
                select(RefreshToken).where(
                    RefreshToken.user_id.in_([driver.id, google.id]),
                    RefreshToken.revoked_at.is_(None),
                )
            )
            is None
        )
