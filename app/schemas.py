"""
app/schemas.py
--------------
Defines Pydantic v2 request and response schemas for the API.
All input validation rules (trimming, length bounds, email normalization,
password complexity, and rejecting unknown fields) are enforced here.
"""

from datetime import datetime
from typing import Annotated
from pydantic import BaseModel, BeforeValidator, ConfigDict, EmailStr, Field, field_validator


def _strip_if_str(value: object) -> object:
    """Trim leading and trailing whitespace when the incoming value is a string."""
    if isinstance(value, str):
        return value.strip()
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

    @field_validator("email", mode="after")
    @classmethod
    def normalize_and_check_email_length(cls, value: EmailStr) -> str:
        """
        Normalize the entire email address to lowercase for case-insensitive
        uniqueness, and enforce the RFC 5321 maximum length of 254 characters.
        """
        normalized = str(value).strip().lower()
        if len(normalized) > 254:
            raise ValueError("Email must not exceed 254 characters.")
        return normalized

    @field_validator("password", mode="after")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        """
        Enforce password policy:
        - No leading or trailing whitespace
        - At least one uppercase letter
        - At least one lowercase letter
        - At least one digit
        - At least one special character (non-alphanumeric, non-whitespace)
        """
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


class UserRegisterResponse(BaseModel):
    """
    Response payload schema for successful registration (201 Created).
    Explicitly excludes `password` and `password_hash` so credentials are never leaked.
    """

    model_config = ConfigDict(from_attributes=True)

    id: str = Field(..., description="Unique identifier (UUIDv4) of the created user.")
    full_name: str = Field(..., description="Trimmed full name of the user.")
    email: str = Field(..., description="Lowercase-normalized email address.")
    created_at: datetime = Field(..., description="ISO-8601 UTC creation timestamp.")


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
        description="Machine-readable error code: VALIDATION_ERROR | EMAIL_ALREADY_EXISTS | INTERNAL_ERROR",
    )
    message: str = Field(..., description="Human-readable summary of the error.")
    details: list[ErrorDetail] = Field(
        default_factory=list,
        description="Optional list of field-level error details.",
    )


class ErrorResponse(BaseModel):
    """Top-level wrapper for all API error responses."""

    error: ErrorBody
