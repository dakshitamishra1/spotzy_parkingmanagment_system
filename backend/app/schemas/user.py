"""Fields safe to return to the signed-in user and the admin dashboard."""

from uuid import UUID

from pydantic import BaseModel

from app.models import Role


class UserProfile(BaseModel):
    id: UUID
    full_name: str
    username: str | None
    email: str
    role: Role
    has_password: bool
    google_linked: bool


class AdminDashboard(BaseModel):
    total_users: int
    verified_users: int
    admins: int
