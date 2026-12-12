"""
app/routers/auth.py
-------------------
Authentication and password recovery endpoints:
  POST /api/v1/login            Verify credentials with Argon2id
  POST /api/v1/forgot-password  Generate a single-use 15-minute reset token
  POST /api/v1/reset-password   Reset password using a valid token
"""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.schemas import (
    ErrorResponse,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    LoginRequest,
    LoginResponse,
    ResetPasswordRequest,
    ResetPasswordResponse,
    UserResponse,
)
from app.services.user_service import (
    RESET_TOKEN_TTL_MINUTES,
    authenticate_user,
    request_password_reset,
    reset_password,
)

router = APIRouter(prefix="/api/v1", tags=["Authentication"])


@router.post(
    "/login",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    summary="Sign in with email and password",
    description="Verifies user credentials against the stored Argon2id password hash.",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid credentials"},
        422: {"model": ErrorResponse, "description": "Validation error"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def login_endpoint(
    payload: LoginRequest,
    db: Session = Depends(get_db),
) -> LoginResponse:
    """Handle POST /api/v1/login."""
    user = authenticate_user(db=db, payload=payload)
    return LoginResponse(user=UserResponse.model_validate(user))


@router.post(
    "/forgot-password",
    response_model=ForgotPasswordResponse,
    status_code=status.HTTP_200_OK,
    summary="Request a password reset token",
    description=(
        "Returns a generic response regardless of whether the email exists to prevent "
        "account enumeration. In non-production environments, includes `demo_reset_token` "
        "so the flow can be tested without an SMTP server."
    ),
    responses={
        422: {"model": ErrorResponse, "description": "Validation error"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def forgot_password_endpoint(
    payload: ForgotPasswordRequest,
    db: Session = Depends(get_db),
) -> ForgotPasswordResponse:
    """Handle POST /api/v1/forgot-password."""
    raw_token = request_password_reset(db=db, email=payload.email)
    demo_token = raw_token if settings.APP_ENV.lower() != "production" else None
    return ForgotPasswordResponse(
        message="If an account with that email exists, a password reset token has been generated.",
        expires_in_minutes=RESET_TOKEN_TTL_MINUTES,
        demo_reset_token=demo_token,
    )


@router.post(
    "/reset-password",
    response_model=ResetPasswordResponse,
    status_code=status.HTTP_200_OK,
    summary="Reset password with token",
    description=(
        "Validates the reset token (single-use, 15-minute expiry), enforces password "
        "strength and confirmation match, and stores a new Argon2id hash."
    ),
    responses={
        400: {"model": ErrorResponse, "description": "Invalid or expired reset token"},
        422: {"model": ErrorResponse, "description": "Validation error"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def reset_password_endpoint(
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db),
) -> ResetPasswordResponse:
    """Handle POST /api/v1/reset-password."""
    reset_password(db=db, payload=payload)
    return ResetPasswordResponse()
