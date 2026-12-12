"""
app/services/user_service.py
----------------------------
Encapsulates the business logic for user management:
- `register_user`: duplicate check, Argon2id hashing, persistence, race guard.
- `list_users`: paginated listing ordered by creation timestamp.
- `get_user_by_id`: fetch single user or raise `UserNotFoundError`.
- `update_user`: partial updates with email uniqueness and Argon2id re-hashing.
- `delete_user`: remove an existing user or raise `UserNotFoundError`.
"""

from datetime import datetime, timedelta, timezone
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.errors import (
    EmailAlreadyExistsError,
    InvalidCredentialsError,
    InvalidResetTokenError,
    UserNotFoundError,
)
from app.models import PasswordResetToken, User
from app.schemas import LoginRequest, ResetPasswordRequest, UserRegisterRequest, UserUpdateRequest
from app.security import (
    generate_reset_token,
    hash_password,
    hash_reset_token,
    verify_password,
)

RESET_TOKEN_TTL_MINUTES = 15


def _commit_with_email_conflict_guard(db: Session, email: str) -> None:
    """Commit the current transaction and map UNIQUE constraint races to 409."""
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise EmailAlreadyExistsError(email=email) from exc


def register_user(db: Session, payload: UserRegisterRequest) -> User:
    """
    Register a new user in the database.

    Args:
        db: Active SQLAlchemy session.
        payload: Validated registration request (email is already trimmed & lowercased).

    Returns:
        The newly created `User` ORM instance.

    Raises:
        EmailAlreadyExistsError: If the email is already registered (pre-check or race condition).
    """
    existing_user = db.scalar(select(User).where(User.email == payload.email))
    if existing_user is not None:
        raise EmailAlreadyExistsError(email=payload.email)

    hashed_password = hash_password(payload.password)

    new_user = User(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=hashed_password,
    )
    db.add(new_user)
    _commit_with_email_conflict_guard(db, payload.email)
    db.refresh(new_user)
    return new_user


def list_users(db: Session, skip: int = 0, limit: int = 50) -> list[User]:
    """Return a paginated list of registered users ordered oldest-first."""
    stmt = select(User).order_by(User.created_at.asc(), User.id.asc()).offset(skip).limit(limit)
    return list(db.scalars(stmt).all())


def get_user_by_id(db: Session, user_id: str) -> User:
    """Fetch a single user by UUID or raise `UserNotFoundError`."""
    user = db.get(User, user_id)
    if user is None:
        raise UserNotFoundError(user_id=user_id)
    return user


def update_user(db: Session, user_id: str, payload: UserUpdateRequest) -> User:
    """
    Partially update an existing user's full_name, email, and/or password.

    Raises:
        UserNotFoundError: If no user exists with `user_id`.
        EmailAlreadyExistsError: If the updated email belongs to another user.
    """
    user = get_user_by_id(db, user_id)

    if payload.email is not None and payload.email != user.email:
        conflict = db.scalar(
            select(User).where(User.email == payload.email, User.id != user_id)
        )
        if conflict is not None:
            raise EmailAlreadyExistsError(email=payload.email)
        user.email = payload.email

    if payload.full_name is not None:
        user.full_name = payload.full_name

    if payload.password is not None:
        user.password_hash = hash_password(payload.password)

    _commit_with_email_conflict_guard(db, user.email)
    db.refresh(user)
    return user


def delete_user(db: Session, user_id: str) -> str:
    """
    Delete a user by UUID.

    Raises:
        UserNotFoundError: If no user exists with `user_id`.
    """
    user = get_user_by_id(db, user_id)
    db.delete(user)
    db.commit()
    return user_id


def authenticate_user(db: Session, payload: LoginRequest) -> User:
    """
    Verify user credentials against the stored Argon2id hash.

    Raises:
        InvalidCredentialsError: If the email does not exist or password mismatches.
    """
    user = db.scalar(select(User).where(User.email == payload.email))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise InvalidCredentialsError()
    return user


def request_password_reset(db: Session, email: str) -> str | None:
    """
    Create a single-use, time-limited password reset token for `email` if found.
    Returns the raw token for prototype delivery, or None if the email is unknown.
    """
    user = db.scalar(select(User).where(User.email == email))
    if user is None:
        return None

    # Invalidate any earlier active reset tokens for this user
    db.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used.is_(False))
        .values(used=True)
    )

    raw_token = generate_reset_token()
    reset_record = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_reset_token(raw_token),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=RESET_TOKEN_TTL_MINUTES),
    )
    db.add(reset_record)
    db.commit()
    return raw_token


def reset_password(db: Session, payload: ResetPasswordRequest) -> None:
    """
    Validate a reset token, update the user's Argon2id password hash, and mark the
    token as consumed so it cannot be reused.
    """
    token_hash = hash_reset_token(payload.token)
    record = db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
    )
    if record is None or record.used:
        raise InvalidResetTokenError()

    expires_at = (
        record.expires_at.replace(tzinfo=timezone.utc)
        if record.expires_at.tzinfo is None
        else record.expires_at
    )
    if expires_at <= datetime.now(timezone.utc):
        raise InvalidResetTokenError()

    user = db.get(User, record.user_id)
    if user is None:
        raise InvalidResetTokenError()

    user.password_hash = hash_password(payload.new_password)
    record.used = True
    db.commit()
