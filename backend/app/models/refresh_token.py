"""Each rotation adds a row to the original login's refresh-token family."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.config.database import Base


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[UUID] = mapped_column(
        primary_key=True, server_default=func.gen_random_uuid()
    )
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    family_id: Mapped[UUID] = mapped_column(index=True)
    token_hash: Mapped[str] = mapped_column(unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    replaced_by: Mapped[UUID | None]

    __table_args__ = (
        CheckConstraint("expires_at > created_at", name="ck_refresh_tokens_expiry"),
        CheckConstraint(
            "replaced_by IS NULL OR (replaced_by <> id AND revoked_at IS NOT NULL)",
            name="ck_refresh_tokens_rotation",
        ),
        # A replacement must belong to this user and this login session.
        UniqueConstraint("id", "user_id", "family_id", name="uq_refresh_tokens_member"),
        ForeignKeyConstraint(
            ["replaced_by", "user_id", "family_id"],
            ["refresh_tokens.id", "refresh_tokens.user_id", "refresh_tokens.family_id"],
            name="fk_refresh_tokens_replacement",
        ),
    )
