"""
app/services/user_service.py
----------------------------
Encapsulates the business logic for user registration:
1. Checks for an existing user with the same normalized (lowercase) email.
2. Hashes the plaintext password using Argon2id.
3. Persists the new User record in SQLite.
4. Catches SQLAlchemy `IntegrityError` to safely handle concurrent duplicate
   registration race conditions.
"""

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.errors import EmailAlreadyExistsError
from app.models import User
from app.schemas import UserRegisterRequest
from app.security import hash_password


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
    # Step 1: Fast pre-check for duplicate email
    existing_user = db.scalar(select(User).where(User.email == payload.email))
    if existing_user is not None:
        raise EmailAlreadyExistsError(email=payload.email)

    # Step 2: Hash the password with Argon2id (never store or log plaintext)
    hashed_password = hash_password(payload.password)

    # Step 3: Create and persist the user record
    new_user = User(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=hashed_password,
    )
    db.add(new_user)

    try:
        db.commit()
    except IntegrityError as exc:
        # Step 4: Race-condition guard — if two identical requests pass the
        # pre-check simultaneously, the DB UNIQUE constraint triggers IntegrityError.
        db.rollback()
        raise EmailAlreadyExistsError(email=payload.email) from exc

    db.refresh(new_user)
    return new_user
