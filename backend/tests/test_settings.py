from secrets import token_urlsafe

import pytest
from pydantic import ValidationError

from app.config.settings import BACKEND_DIR, Settings


@pytest.fixture(autouse=True)
def clear_config(monkeypatch):
    for name in Settings.model_fields:
        monkeypatch.delenv(name, raising=False)


def config(**values):
    return Settings(
        _env_file=None, DATABASE_URL="postgresql+psycopg://localhost/test", **values
    )


@pytest.fixture
def production():
    return {
        "APP_ENV": "production",
        "API_ORIGIN": "https://api.spotzy.example/",
        "FRONTEND_ORIGIN": "https://spotzy.example",
        "JWT_SECRET": token_urlsafe(48),
        "GOOGLE_CLIENT_ID": "test-client",
        "GOOGLE_CLIENT_SECRET": token_urlsafe(32),
        "SMTP_HOST": "smtp.spotzy.example",
        "SMTP_PORT": 587,
        "SMTP_USERNAME": "test-mailer",
        "SMTP_PASSWORD": token_urlsafe(32),
        "SMTP_STARTTLS": True,
        "EMAIL_FROM": "accounts@example.com",
    }


def test_example_loads_without_credentials():
    example = Settings(_env_file=BACKEND_DIR / ".env.example")
    assert example.APP_ENV == "development"
    assert example.GOOGLE_CLIENT_SECRET is None
    assert example.SMTP_PASSWORD is None
    assert not example.secure_cookies
    assert example.ACCESS_TOKEN_MINUTES == 15
    assert example.REFRESH_TOKEN_DAYS == 7
    assert example.JWT_SECRET != config().JWT_SECRET


def test_missing_database_url():
    with pytest.raises(ValidationError, match="DATABASE_URL"):
        Settings(_env_file=None)


def test_production_urls_and_redaction(production):
    settings = config(**production)
    assert settings.secure_cookies
    assert (
        settings.google_redirect_uri
        == "https://api.spotzy.example/api/v1/auth/google/callback"
    )
    for field in ("JWT_SECRET", "SMTP_PASSWORD", "GOOGLE_CLIENT_SECRET"):
        assert production[field] not in repr(settings)
    assert settings.DATABASE_URL not in repr(settings)


@pytest.mark.parametrize(
    "field", ["JWT_SECRET", "GOOGLE_CLIENT_SECRET", "SMTP_PASSWORD"]
)
def test_missing_secret_is_rejected_without_exposing_other_secrets(production, field):
    production.pop(field)
    with pytest.raises(ValidationError, match=field) as error:
        config(**production)
    assert all(
        value not in str(error.value)
        for key, value in production.items()
        if key.endswith(("SECRET", "PASSWORD"))
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"APP_ENV": "prodution"},
        {"REQUIRE_EMAIL_VERIFICATION": False},
        {"APP_ENV": "staging", "REQUIRE_EMAIL_VERIFICATION": False},
        {"APP_ENV": "staging", "JWT_SECRET": None},
        {"JWT_SECRET": "too short"},
        {"GOOGLE_CLIENT_SECRET": "   "},
        {"SMTP_PASSWORD": "   "},
        {"JWT_AUDIENCE": "   "},
        {"FRONTEND_ORIGIN": "http://spotzy.example"},
        {"API_ORIGIN": "http://api.spotzy.example"},
        {"GOOGLE_CLIENT_ID": None, "GOOGLE_CLIENT_SECRET": None},
        {"SMTP_USERNAME": None, "SMTP_PASSWORD": None},
        {"SMTP_STARTTLS": False},
        {"EMAIL_FROM": "spotzy@example.com"},
        {"LOGIN_PER_MINUTE": 0},
        {"ACCESS_TOKEN_MINUTES": -1},
        {"REFRESH_TOKEN_DAYS": 0},
    ],
)
def test_invalid_deployment(production, overrides):
    with pytest.raises(ValidationError):
        config(**(production | overrides))


@pytest.mark.parametrize(
    "origin",
    [
        "*",
        "https://*.example.com",
        "https://user:password@example.com",
        "https://app.example.com/path",
        "https://app.example.com?query=1",
        "https://app.example.com#fragment",
        "ftp://app.example.com",
    ],
)
def test_reject_non_origins(origin):
    with pytest.raises(ValidationError):
        config(FRONTEND_ORIGIN=origin)
