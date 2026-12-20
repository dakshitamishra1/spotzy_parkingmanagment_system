"""Every route in this router requires a current database administrator role."""

from fastapi import APIRouter, Depends
from sqlalchemy import func, select

from app.dependencies.auth import Database, require_admin
from app.models import Role, User
from app.schemas.auth import AuthMessage
from app.schemas.user import AdminDashboard

router = APIRouter(
    prefix="/api/v1/admin",
    tags=["Administration"],
    dependencies=[Depends(require_admin)],
    responses={
        401: {"model": AuthMessage, "description": "Missing or invalid authentication"},
        403: {"model": AuthMessage, "description": "Administrator access required"},
    },
)


@router.get("/dashboard")
def dashboard(db: Database) -> AdminDashboard:
    """Count all accounts, accounts with verified email and accounts with the ADMIN role."""
    counts = (
        db.execute(
            select(
                func.count(User.id).label("total_users"),
                func.count(User.email_verified_at).label("verified_users"),
                func.count(User.id).filter(User.role == Role.ADMIN).label("admins"),
            )
        )
        .mappings()
        .one()
    )
    return AdminDashboard.model_validate(counts)
