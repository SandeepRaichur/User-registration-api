"""
app/routers/register.py
-----------------------
Defines the HTTP route for user registration:
  POST /api/v1/register

Validates incoming JSON via `UserRegisterRequest`, delegates persistence
to `user_service.register_user`, and returns `UserRegisterResponse` (201 Created).
"""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas import ErrorResponse, UserRegisterRequest, UserRegisterResponse
from app.services.user_service import register_user

router = APIRouter(prefix="/api/v1", tags=["Registration"])


@router.post(
    "/register",
    response_model=UserRegisterResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    description=(
        "Validates input fields, hashes the password with Argon2id, enforces "
        "case-insensitive email uniqueness, and persists the new user."
    ),
    responses={
        409: {"model": ErrorResponse, "description": "Email already registered"},
        422: {"model": ErrorResponse, "description": "Validation error"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def register_endpoint(
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
) -> UserRegisterResponse:
    """Handle POST /api/v1/register and return the created user profile."""
    user = register_user(db=db, payload=payload)
    return UserRegisterResponse.model_validate(user)
