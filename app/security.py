"""
app/security.py
---------------
Handles password hashing and verification using Argon2id via `argon2-cffi`.
Each password hash automatically receives a unique cryptographically random
salt, and an optional server-side `PASSWORD_PEPPER` from environment config
is mixed in before hashing/verification.
"""

import hashlib
import secrets
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.config import settings

# Configure Argon2id (recommended variant for password hashing, resistant to
# both GPU cracking and side-channel attacks). `argon2-cffi` automatically
# generates a unique 16-byte random salt for every call to `.hash()`.
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


def _apply_pepper(plain_password: str) -> str:
    """
    Combine the plaintext password with the configured server-side pepper
    (if `PASSWORD_PEPPER` is set in environment variables).
    """
    if settings.PASSWORD_PEPPER:
        return f"{plain_password}{settings.PASSWORD_PEPPER}"
    return plain_password


def hash_password(plain_password: str) -> str:
    """
    Hash a plaintext password using Argon2id with a unique random salt.
    Returns the encoded Argon2id hash string safe for database storage.
    """
    peppered = _apply_pepper(plain_password)
    return _password_hasher.hash(peppered)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """
    Verify a plaintext password against a stored Argon2id hash.
    Returns True if it matches, False otherwise.
    """
    peppered = _apply_pepper(plain_password)
    try:
        return _password_hasher.verify(password_hash, peppered)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def generate_reset_token() -> str:
    """Generate a cryptographically random URL-safe password reset token."""
    return secrets.token_urlsafe(32)


def hash_reset_token(token: str) -> str:
    """Hash a reset token with SHA-256 before database storage or lookup."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
