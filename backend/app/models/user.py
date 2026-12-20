"""One account for both password and Google sign-in."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, Enum, Index, func, true
from sqlalchemy.orm import Mapped, mapped_column

from app.config.database import Base


class Role(StrEnum):
    USER = "USER"
    ADMIN = "ADMIN"


class User(Base):
    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid()
    )
    full_name: Mapped[str]
    username: Mapped[str | None] = mapped_column()
    email: Mapped[str] = mapped_column()
    password_hash: Mapped[str | None]
    google_subject: Mapped[str | None] = mapped_column(unique=True)
    role: Mapped[Role] = mapped_column(
        Enum(Role, native_enum=False, create_constraint=True, name="ck_users_role"),
        server_default=Role.USER.value,
    )
    is_active: Mapped[bool] = mapped_column(server_default=true())
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    __table_args__ = (
        Index("uq_users_email_lower", func.lower(email), unique=True),
        Index("uq_users_username_lower", func.lower(username), unique=True),
        CheckConstraint("email = btrim(email) AND email <> ''", name="ck_users_email"),
        CheckConstraint(
            "username = btrim(username) AND username <> '' AND strpos(username, '@') = 0",
            name="ck_users_username",
        ),
        CheckConstraint(
            "password_hash IS NOT NULL OR google_subject IS NOT NULL",
            name="ck_users_login_method",
        ),
        CheckConstraint(
            "password_hash IS NULL OR (username IS NOT NULL AND btrim(password_hash) <> '')",
            name="ck_users_password_account",
        ),
        CheckConstraint("btrim(google_subject) <> ''", name="ck_users_google_subject"),
    )
