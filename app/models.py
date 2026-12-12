"""
app/models.py
-------------
Defines the SQLAlchemy ORM database models.
Currently contains the `User` table, which stores registered user accounts
with a unique, lowercase-normalized email constraint and an Argon2id password hash.
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(Base):
    """
    SQLAlchemy ORM model representing the `users` table.

    Security & Business Rules:
    - `email` has a database-level UNIQUE constraint and index to enforce
      uniqueness even under concurrent requests.
    - `password_hash` stores ONLY the salted Argon2id hash, never plaintext.
    """

    __tablename__ = "users"

    # UUIDv4 string primary key
    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )

    # Trimmed display name (2 to 100 characters)
    full_name: Mapped[str] = mapped_column(String(100), nullable=False)

    # Lowercase-normalized email address (max 254 chars, strictly unique)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True, nullable=False)

    # Argon2id password hash (includes algorithm params, salt, and digest)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    # UTC timestamp when the user was created
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utc_now,
        nullable=False,
    )

    reset_tokens: Mapped[list["PasswordResetToken"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )


class PasswordResetToken(Base):
    """
    Stores single-use, time-limited password reset tokens as SHA-256 hashes.
    Plaintext reset tokens are never persisted in the database.
    """

    __tablename__ = "password_reset_tokens"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=_utc_now,
        nullable=False,
    )

    user: Mapped["User"] = relationship(back_populates="reset_tokens")
