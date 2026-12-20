"""Resolve the current account and permissions from PostgreSQL on every request."""

from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.models import Role, User
from app.schemas.token import AccessClaims
from app.services.token_service import can_use_session, decode_access_token

Database = Annotated[Session, Depends(get_db)]
bearer = HTTPBearer(bearerFormat="JWT", auto_error=False)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="Invalid or missing access token",
        headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
    )


def get_access_claims(
    request: Request,
    response: Response,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> AccessClaims:
    if credentials is None or len(request.headers.getlist("authorization")) != 1:
        raise _unauthorized()
    try:
        claims = decode_access_token(credentials.credentials)
    except jwt.InvalidTokenError:
        raise _unauthorized() from None

    response.headers["Cache-Control"] = "no-store"
    return claims


CurrentClaims = Annotated[AccessClaims, Depends(get_access_claims)]


def get_current_user(claims: CurrentClaims, db: Database) -> User:
    user = db.get(User, claims.sub, populate_existing=True)
    if user is None or not can_use_session(user):
        raise _unauthorized()
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_admin(user: CurrentUser) -> User:
    if user.role != Role.ADMIN:
        raise HTTPException(
            status_code=403,
            detail="Administrator access required",
            headers={"Cache-Control": "no-store"},
        )
    return user
