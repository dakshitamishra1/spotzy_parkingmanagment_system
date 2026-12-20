"""Validated access claims and the public token response."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictInt

from app.models import Role


class AccessClaims(BaseModel):
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    sub: UUID
    sid: UUID
    jti: UUID
    role: Role
    iss: str
    aud: str
    iat: StrictInt
    exp: StrictInt
    token_use: Literal["access"]


class AccessTokenResponse(BaseModel):
    access_token: str = Field(repr=False)
    token_type: Literal["bearer"] = "bearer"
