"""Public input and response contracts for password authentication."""

from typing import Annotated

from email_validator import EmailNotValidError, validate_email
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
    field_validator,
)


class AuthRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


def normalize_email(value: str) -> str:
    try:
        address = validate_email(value.strip(), check_deliverability=False)
    except EmailNotValidError:
        raise ValueError("Invalid email address") from None
    return address.normalized.lower()


class EmailRequest(AuthRequest):
    email: str = Field(max_length=320, json_schema_extra={"format": "email"})

    @field_validator("email")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return normalize_email(value)


def validate_password(value: SecretStr) -> SecretStr:
    password = value.get_secret_value()
    if not password.strip():
        raise ValueError("Password cannot be blank")
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("Invalid password encoding") from None
    return value


Username = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, pattern=r"^[a-zA-Z0-9_.-]{3,32}$"
    ),
]
NewPassword = Annotated[
    SecretStr, Field(min_length=10, max_length=128), AfterValidator(validate_password)
]


class RegisterRequest(EmailRequest):
    full_name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)
    ]
    username: Username
    password: NewPassword

    @field_validator("full_name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("Invalid full name")
        return value


class LoginRequest(AuthRequest):
    identifier: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=320)
    ]
    password: SecretStr = Field(min_length=1, max_length=128)

    @field_validator("identifier")
    @classmethod
    def normalize_identifier(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("Invalid identifier")
        return normalize_email(value) if "@" in value else value.lower()


class VerifyEmailRequest(AuthRequest):
    token: SecretStr = Field(min_length=1, max_length=128)


class LinkGoogleRequest(AuthRequest):
    current_password: SecretStr = Field(min_length=1, max_length=128)


class GoogleAuthorization(BaseModel):
    authorization_url: str


class SetPasswordRequest(AuthRequest):
    username: Username | None = None
    new_password: NewPassword


class ChangePasswordRequest(AuthRequest):
    current_password: SecretStr = Field(min_length=1, max_length=128)
    new_password: NewPassword


class ResetPasswordRequest(AuthRequest):
    token: SecretStr = Field(min_length=1, max_length=128)
    new_password: NewPassword


class AuthMessage(BaseModel):
    detail: str


class VerificationResponse(AuthMessage):
    """Deployment-wide policy, independent of whether the submitted account exists."""

    verification_required: bool
