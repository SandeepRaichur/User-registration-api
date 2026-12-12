"""
app/schemas.py
--------------
Defines Pydantic v2 request and response schemas for the API.
All input validation rules (trimming, length bounds, email normalization,
password complexity, and rejecting unknown fields) are enforced here.
"""

from datetime import datetime
from typing import Annotated
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    EmailStr,
    Field,
    ValidationInfo,
    field_validator,
    model_validator,
)


def _strip_if_str(value: object) -> object:
    """Trim leading and trailing whitespace when the incoming value is a string."""
    if isinstance(value, str):
        return value.strip()
    return value


def _normalize_email(value: EmailStr) -> str:
    """Normalize an email address to lowercase and enforce RFC 5321 max length."""
    normalized = str(value).strip().lower()
    if len(normalized) > 254:
        raise ValueError("Email must not exceed 254 characters.")
    return normalized


def _validate_password_strength(value: str) -> str:
    """Enforce password complexity and no-edge-whitespace rules."""
    if value != value.strip():
        raise ValueError("Password must not have leading or trailing whitespace.")
    if not any(ch.isupper() for ch in value):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not any(ch.islower() for ch in value):
        raise ValueError("Password must contain at least one lowercase letter.")
    if not any(ch.isdigit() for ch in value):
        raise ValueError("Password must contain at least one digit.")
    if not any(not ch.isalnum() and not ch.isspace() for ch in value):
        raise ValueError("Password must contain at least one special character.")
    return value


# Reusable annotated type for trimmed strings (used for full_name and email)
TrimmedStr = Annotated[str, BeforeValidator(_strip_if_str)]


class UserRegisterRequest(BaseModel):
    """
    Request payload schema for POST /api/v1/register.
    Rejects any unexpected/extra JSON fields (`extra="forbid"`).
    """

    model_config = ConfigDict(extra="forbid")

    full_name: TrimmedStr = Field(
        ...,
        min_length=2,
        max_length=100,
        description="User's full name (trimmed, 2-100 characters).",
        examples=["Alice Johnson"],
    )

    email: Annotated[EmailStr, BeforeValidator(_strip_if_str)] = Field(
        ...,
        max_length=254,
        description="Valid email address (trimmed, normalized to lowercase, max 254 characters).",
        examples=["alice@example.com"],
    )

    password: str = Field(
        ...,
        min_length=8,
        max_length=64,
        description=(
            "Password (8-64 characters; must include uppercase, lowercase, digit, "
            "and special character; no leading/trailing whitespace)."
        ),
        examples=["S3cure!Pass"],
    )

    confirm_password: str | None = Field(
        default=None,
        description="Optional password confirmation; when provided, must match `password`.",
    )

    @field_validator("email", mode="after")
    @classmethod
    def normalize_and_check_email_length(cls, value: EmailStr) -> str:
        """Normalize the entire email address to lowercase and check max length."""
        return _normalize_email(value)

    @field_validator("password", mode="after")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        """Enforce password policy on registration."""
        return _validate_password_strength(value)

    @field_validator("confirm_password", mode="after")
    @classmethod
    def validate_confirm_password(cls, value: str | None, info: ValidationInfo) -> str | None:
        """Ensure confirm_password matches password when supplied."""
        if value is None:
            return None
        password = info.data.get("password")
        if password is not None and value != password:
            raise ValueError("Passwords do not match.")
        return value

    @model_validator(mode="after")
    def reject_null_confirm_password(self) -> "UserRegisterRequest":
        """Reject explicit null for confirm_password if the key is sent."""
        if "confirm_password" in self.model_fields_set and self.confirm_password is None:
            raise ValueError("confirm_password must not be null.")
        return self


class UserUpdateRequest(BaseModel):
    """
    Request payload schema for PATCH /api/v1/users/{user_id}.
    All fields are optional, at least one non-null field must be supplied,
    and unknown extra fields are forbidden.
    """

    model_config = ConfigDict(extra="forbid")

    full_name: TrimmedStr | None = Field(
        default=None,
        min_length=2,
        max_length=100,
        description="Updated full name (trimmed, 2-100 characters).",
        examples=["Alice M. Johnson"],
    )

    email: Annotated[EmailStr, BeforeValidator(_strip_if_str)] | None = Field(
        default=None,
        max_length=254,
        description="Updated email address (trimmed, normalized to lowercase, max 254 characters).",
        examples=["alice.new@example.com"],
    )

    password: str | None = Field(
        default=None,
        min_length=8,
        max_length=64,
        description=(
            "Updated password (8-64 characters; must include uppercase, lowercase, digit, "
            "and special character; no leading/trailing whitespace)."
        ),
        examples=["N3wS3cure!Pass"],
    )

    confirm_password: str | None = Field(
        default=None,
        description="Optional confirmation when updating `password`.",
    )

    @field_validator("email", mode="after")
    @classmethod
    def normalize_and_check_email_length(cls, value: EmailStr | None) -> str | None:
        """Normalize the email address when provided."""
        if value is None:
            return None
        return _normalize_email(value)

    @field_validator("password", mode="after")
    @classmethod
    def validate_password_strength(cls, value: str | None) -> str | None:
        """Enforce password policy when a new password is provided."""
        if value is None:
            return None
        return _validate_password_strength(value)

    @field_validator("confirm_password", mode="after")
    @classmethod
    def validate_confirm_password(cls, value: str | None, info: ValidationInfo) -> str | None:
        """Verify confirm_password matches password when provided."""
        if value is None:
            return None
        password = info.data.get("password")
        if password is not None and value != password:
            raise ValueError("Passwords do not match.")
        return value

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> "UserUpdateRequest":
        """Reject empty payloads, explicit nulls, or confirm_password without password."""
        if not self.model_fields_set:
            raise ValueError("At least one field (full_name, email, or password) must be provided.")
        for field_name in self.model_fields_set:
            if getattr(self, field_name) is None:
                raise ValueError(f"{field_name} must not be null.")
        if self.confirm_password is not None and self.password is None:
            raise ValueError("password must be provided when confirm_password is supplied.")
        return self


class UserRegisterResponse(BaseModel):
    """
    Response payload schema for user resources (201 Created / 200 OK).
    Explicitly excludes `password` and `password_hash` so credentials are never leaked.
    """

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Unique identifier (UUIDv4) of the user.")
    full_name: str = Field(..., description="Trimmed full name of the user.")
    email: str = Field(..., description="Lowercase-normalized email address.")
    created_at: datetime = Field(..., description="ISO-8601 UTC creation timestamp.")


UserResponse = UserRegisterResponse


class DeleteUserResponse(BaseModel):
    """Response schema for DELETE /api/v1/users/{user_id}."""

    id: str = Field(..., description="UUIDv4 of the deleted user.")
    message: str = Field(default="User deleted successfully.", description="Confirmation message.")


class LoginRequest(BaseModel):
    """Request payload schema for POST /api/v1/login."""

    model_config = ConfigDict(extra="forbid")

    email: Annotated[EmailStr, BeforeValidator(_strip_if_str)] = Field(
        ...,
        max_length=254,
        description="Registered email address (case-insensitive).",
    )
    password: str = Field(..., min_length=1, max_length=64, description="Account password.")

    @field_validator("email", mode="after")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email to lowercase for lookup."""
        return _normalize_email(value)


class LoginResponse(BaseModel):
    """Response schema for successful authentication."""

    message: str = Field(default="Login successful.")
    user: UserResponse


class ForgotPasswordRequest(BaseModel):
    """Request payload schema for POST /api/v1/forgot-password."""

    model_config = ConfigDict(extra="forbid")

    email: Annotated[EmailStr, BeforeValidator(_strip_if_str)] = Field(
        ...,
        max_length=254,
        description="Account email address to generate a reset token for.",
    )

    @field_validator("email", mode="after")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email to lowercase for lookup."""
        return _normalize_email(value)


class ForgotPasswordResponse(BaseModel):
    """
    Generic response for POST /api/v1/forgot-password.
    Includes `demo_reset_token` only outside production so prototypes without
    an SMTP server can demonstrate the complete reset flow.
    """

    message: str
    expires_in_minutes: int = Field(default=15)
    demo_reset_token: str | None = Field(
        default=None,
        description="Preview token shown only in non-production environments (no email server).",
    )


class ResetPasswordRequest(BaseModel):
    """Request payload schema for POST /api/v1/reset-password."""

    model_config = ConfigDict(extra="forbid")

    token: TrimmedStr = Field(..., min_length=10, description="Password reset token.")
    new_password: str = Field(
        ...,
        min_length=8,
        max_length=64,
        description="New password meeting strength policy.",
    )
    confirm_password: str = Field(..., description="Must match `new_password`.")

    @field_validator("new_password", mode="after")
    @classmethod
    def validate_new_password_strength(cls, value: str) -> str:
        """Enforce password policy on reset."""
        return _validate_password_strength(value)

    @field_validator("confirm_password", mode="after")
    @classmethod
    def validate_confirm_password(cls, value: str, info: ValidationInfo) -> str:
        """Verify confirm_password matches new_password."""
        new_password = info.data.get("new_password")
        if new_password is not None and value != new_password:
            raise ValueError("Passwords do not match.")
        return value


class ResetPasswordResponse(BaseModel):
    """Response schema for successful password reset."""

    message: str = Field(default="Password has been reset successfully.")


class HealthResponse(BaseModel):
    """Response schema for GET /health."""

    status: str = Field(default="ok", description="Service health status.")


class ErrorDetail(BaseModel):
    """Single field-level error entry inside the standard error response."""

    field: str = Field(..., description="Name of the field that caused the error.")
    issue: str = Field(..., description="Human-readable description of the issue.")


class ErrorBody(BaseModel):
    """Structured error body returned for all 4xx and 5xx responses."""

    code: str = Field(
        ...,
        description=(
            "Machine-readable error code: "
            "VALIDATION_ERROR | USER_NOT_FOUND | EMAIL_ALREADY_EXISTS | "
            "INVALID_CREDENTIALS | INVALID_OR_EXPIRED_TOKEN | INTERNAL_ERROR"
        ),
    )
    message: str = Field(..., description="Human-readable summary of the error.")
    details: list[ErrorDetail] = Field(
        default_factory=list,
        description="Optional list of field-level error details.",
    )


class ErrorResponse(BaseModel):
    """Top-level wrapper for all API error responses."""

    error: ErrorBody
