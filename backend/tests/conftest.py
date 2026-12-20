"""Keep API tests independent of developer credentials and the application database."""

import os
import shutil
import subprocess
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import URL, create_engine
from sqlalchemy.orm import sessionmaker

os.environ["APP_ENV"] = "test"
os.environ["REQUIRE_EMAIL_VERIFICATION"] = "true"
os.environ["DATABASE_URL"] = "postgresql+psycopg://localhost/spotzy_test"
os.environ["FRONTEND_ORIGIN"] = "http://localhost:5173"
os.environ["API_ORIGIN"] = "http://localhost:8000"

pytest_plugins = ["google_provider"]

HEADERS = {"Origin": "http://localhost:5173", "X-Spotzy-CSRF": "1"}


@pytest.fixture
def anyio_backend():
    return "asyncio", {"use_uvloop": find_spec("uvloop") is not None}


@pytest.fixture(scope="session")
def sessions():
    from app.config.settings import BACKEND_DIR

    if not shutil.which("pg_config") or (hasattr(os, "geteuid") and os.geteuid() == 0):
        pytest.skip("PostgreSQL server tools and a non-root user are required")
    binaries = Path(
        subprocess.check_output(["pg_config", "--bindir"], text=True).strip()
    )
    if not (binaries / "pg_ctl").exists():
        pytest.skip("Install PostgreSQL server tools to exercise session locking")
    with TemporaryDirectory(prefix="spotzy-sessions-") as root:
        data = Path(root) / "data"
        subprocess.run(
            [
                binaries / "initdb",
                "-D",
                data,
                "--no-sync",
                "--auth-host=reject",
                "--auth-local=trust",
                "--username=spotzy_test",
                "--locale=C",
                "--encoding=UTF8",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        # Only this user's private directory can access the socket. Never listen on TCP.
        with (data / "postgresql.conf").open("a") as config:
            config.write(
                f"\nlisten_addresses = ''\nunix_socket_directories = '{root}'\n"
            )
        ctl = [binaries / "pg_ctl", "-D", data, "-w"]
        subprocess.run([*ctl, "-l", Path(root) / "postgres.log", "start"], check=True)
        try:
            engine = create_engine(
                URL.create(
                    "postgresql+psycopg",
                    username="spotzy_test",
                    database="postgres",
                    query={"host": root, "options": "-c lock_timeout=5000"},
                )
            )
            try:
                with engine.begin() as conn:
                    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
                    cfg.attributes["connection"] = conn
                    command.upgrade(cfg, "head")
                    command.check(cfg)
                yield sessionmaker(engine, autoflush=False)
            finally:
                engine.dispose()
        finally:
            subprocess.run([*ctl, "stop", "-m", "fast"], check=True)


@pytest.fixture
def isolated_app(sessions):
    from app.config.database import get_db
    from app.main import app

    def get_test_db():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = get_test_db
    try:
        yield app
    finally:
        app.dependency_overrides.pop(get_db)


@pytest.fixture
def auth_client(isolated_app):
    with TestClient(isolated_app, headers=HEADERS) as api:
        yield api
