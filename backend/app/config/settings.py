"""Runtime configuration shared by the API and database layer."""

import os
from pathlib import Path
from secrets import token_urlsafe
from typing import Literal, Self

from pydantic import (
    AnyHttpUrl,
    EmailStr,
    Field,
    PositiveInt,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
JWT_ALGORITHM = "HS256"
CSRF_HEADER = "X-Spotzy-CSRF"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=None if os.getenv("APP_ENV") == "test" else BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        env_ignore_empty=True,
        extra="ignore",
        hide_input_in_errors=True,
    )

    APP_NAME: str = "Spotzy"
    APP_ENV: Literal["development", "test", "staging", "production"] = "development"
    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = Field(default=8000, ge=1, le=65535)
    DATABASE_URL: str = Field(min_length=1, repr=False)

    FRONTEND_ORIGIN: str = "http://localhost:5173"
    API_ORIGIN: str = "http://localhost:8000"

    JWT_SECRET: SecretStr | None = None
    JWT_ISSUER: str = Field(default="spotzy", min_length=1)
    JWT_AUDIENCE: str = Field(default="spotzy-api", min_length=1)
    ACCESS_TOKEN_MINUTES: PositiveInt = 15
    REFRESH_TOKEN_DAYS: PositiveInt = 7
    REQUIRE_EMAIL_VERIFICATION: bool = True
    EMAIL_VERIFICATION_MINUTES: PositiveInt = 60
    PASSWORD_RESET_MINUTES: PositiveInt = 15
    OAUTH_STATE_MINUTES: PositiveInt = 5

    GOOGLE_CLIENT_ID: str | None = None
    GOOGLE_CLIENT_SECRET: SecretStr | None = None

    SMTP_HOST: str = Field(default="localhost", min_length=1)
    SMTP_PORT: int = Field(default=1025, ge=1, le=65535)
    SMTP_USERNAME: str | None = None
    SMTP_PASSWORD: SecretStr | None = None
    SMTP_STARTTLS: bool = False
    EMAIL_FROM: EmailStr = "spotzy@example.com"

    # Per-minute request budgets for authentication endpoints.
    LOGIN_PER_MINUTE: PositiveInt = 5
    REGISTER_PER_MINUTE: PositiveInt = 3
    RESEND_PER_MINUTE: PositiveInt = 2
    RECOVERY_PER_MINUTE: PositiveInt = 3
    VERIFY_PER_MINUTE: PositiveInt = 5

    @field_validator(
        "GOOGLE_CLIENT_ID",
        "GOOGLE_CLIENT_SECRET",
        "SMTP_USERNAME",
        "SMTP_PASSWORD",
        "SMTP_HOST",
        "JWT_ISSUER",
        "JWT_AUDIENCE",
        "DATABASE_URL",
        mode="before",
    )
    @classmethod
    def reject_blank_values(cls, value):
        if isinstance(value, str) and not value.strip():
            raise ValueError("A configured value cannot be blank")
        return value

    @field_validator("FRONTEND_ORIGIN", "API_ORIGIN")
    @classmethod
    def validate_origin(cls, value: str) -> str:
        url = AnyHttpUrl(value)
        if (
            url.username is not None
            or url.password is not None
            or url.path != "/"
            or url.query is not None
            or url.fragment is not None
            or "*" in value
            or "," in value
        ):
            raise ValueError("Use a single origin with only scheme, host and port")
        return str(url).removesuffix("/")

    @field_validator("JWT_SECRET")
    @classmethod
    def validate_signing_key(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None and len(value.get_secret_value().strip().encode()) < 32:
            raise ValueError("JWT_SECRET must contain at least 32 bytes")
        return value

    @model_validator(mode="after")
    def validate_environment(self) -> Self:
        deployed = self.APP_ENV in {"staging", "production"}
        if self.JWT_SECRET is None:
            if deployed:
                raise ValueError("JWT_SECRET is required in staging and production")
            # Local servers can start without a shared or checked-in signing key.
            self.JWT_SECRET = SecretStr(token_urlsafe(48))

        if bool(self.GOOGLE_CLIENT_ID) != bool(self.GOOGLE_CLIENT_SECRET):
            raise ValueError("Supply both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET")
        if bool(self.SMTP_USERNAME) != bool(self.SMTP_PASSWORD):
            raise ValueError("Supply both SMTP_USERNAME and SMTP_PASSWORD")
        if self.SMTP_PASSWORD and not self.SMTP_STARTTLS:
            raise ValueError("SMTP credentials require SMTP_STARTTLS")

        if deployed:
            if not self.REQUIRE_EMAIL_VERIFICATION:
                raise ValueError(
                    "Email verification is required in staging and production"
                )
            if not all(
                origin.startswith("https://")
                for origin in (self.FRONTEND_ORIGIN, self.API_ORIGIN)
            ):
                raise ValueError("Both browser origins require HTTPS")
            if not self.GOOGLE_CLIENT_ID:
                raise ValueError("Google credentials are required")
            if not self.SMTP_USERNAME or not self.SMTP_STARTTLS:
                raise ValueError("Authenticated SMTP with STARTTLS is required")
            if self.SMTP_HOST == "localhost" or self.EMAIL_FROM == "spotzy@example.com":
                raise ValueError("Configure SMTP_HOST and EMAIL_FROM for delivery")
        return self

    @property
    def google_redirect_uri(self) -> str:
        return f"{self.API_ORIGIN}/api/v1/auth/google/callback"

    @property
    def secure_cookies(self) -> bool:
        return self.API_ORIGIN.startswith("https://")


settings = Settings()
