"""Register the application tables on the shared SQLAlchemy metadata."""

from app.config.database import Base
from app.models.refresh_token import RefreshToken
from app.models.user import Role, User
from app.models.verification_token import TokenPurpose, VerificationToken

__all__ = ["Base", "RefreshToken", "Role", "TokenPurpose", "User", "VerificationToken"]
