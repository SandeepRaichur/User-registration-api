"""
app/routers/users.py
--------------------
Defines HTTP routes for reading, updating, and deleting registered users:
  GET    /api/v1/users           List users (paginated)
  GET    /api/v1/users/{user_id} Get a user by ID
  PATCH  /api/v1/users/{user_id} Partially update a user
  DELETE /api/v1/users/{user_id} Delete a user
"""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas import DeleteUserResponse, ErrorResponse, UserResponse, UserUpdateRequest
from app.services.user_service import delete_user, get_user_by_id, list_users, update_user

router = APIRouter(prefix="/api/v1/users", tags=["Users"])


@router.get(
    "",
    response_model=list[UserResponse],
    status_code=status.HTTP_200_OK,
    summary="List users",
    description="Returns a paginated list of registered users (without password hashes).",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid pagination query parameters"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def list_users_endpoint(
    skip: int = Query(default=0, ge=0, description="Number of records to skip."),
    limit: int = Query(default=50, ge=1, le=100, description="Maximum records to return (1-100)."),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    """Handle GET /api/v1/users."""
    users = list_users(db=db, skip=skip, limit=limit)
    return [UserResponse.model_validate(user) for user in users]


@router.get(
    "/{user_id}",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Get user by ID",
    description="Retrieves a single user profile by UUID (without password hash).",
    responses={
        404: {"model": ErrorResponse, "description": "User not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def get_user_endpoint(
    user_id: str,
    db: Session = Depends(get_db),
) -> UserResponse:
    """Handle GET /api/v1/users/{user_id}."""
    user = get_user_by_id(db=db, user_id=user_id)
    return UserResponse.model_validate(user)


@router.patch(
    "/{user_id}",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Update user",
    description=(
        "Partially updates a user's full_name, email, and/or password. "
        "Validates all provided fields, re-hashes passwords with Argon2id, and "
        "enforces case-insensitive email uniqueness."
    ),
    responses={
        404: {"model": ErrorResponse, "description": "User not found"},
        409: {"model": ErrorResponse, "description": "Email already registered"},
        422: {"model": ErrorResponse, "description": "Validation error"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def update_user_endpoint(
    user_id: str,
    payload: UserUpdateRequest,
    db: Session = Depends(get_db),
) -> UserResponse:
    """Handle PATCH /api/v1/users/{user_id}."""
    user = update_user(db=db, user_id=user_id, payload=payload)
    return UserResponse.model_validate(user)


@router.delete(
    "/{user_id}",
    response_model=DeleteUserResponse,
    status_code=status.HTTP_200_OK,
    summary="Delete user",
    description="Deletes a registered user by UUID.",
    responses={
        404: {"model": ErrorResponse, "description": "User not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
def delete_user_endpoint(
    user_id: str,
    db: Session = Depends(get_db),
) -> DeleteUserResponse:
    """Handle DELETE /api/v1/users/{user_id}."""
    deleted_id = delete_user(db=db, user_id=user_id)
    return DeleteUserResponse(id=deleted_id)

