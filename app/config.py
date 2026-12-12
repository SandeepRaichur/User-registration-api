"""
app/config.py
-------------
Centralized application configuration loaded from environment variables.
Uses `python-dotenv` to load a local `.env` file during development, while
still allowing real environment variables (e.g., in production or CI) to
take precedence. No secrets are hardcoded here.
"""

import os
from dataclasses import dataclass
from dotenv import load_dotenv

# Load variables from `.env` if present (does not overwrite existing OS env vars)
load_dotenv()


def _default_database_url() -> str:
    """Use writable /tmp SQLite on Vercel when no external DATABASE_URL is configured."""
    if os.getenv("VERCEL"):
        return "sqlite:////tmp/users.db"
    return "sqlite:///./users.db"


def _normalize_database_url(url: str) -> str:
    """Normalize `postgres://` (common in cloud providers) to `postgresql://` for SQLAlchemy 2.x."""
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://"):]
    return url


@dataclass(frozen=True)
class Settings:
    """Immutable container for application-wide configuration settings."""

    # Current runtime environment (e.g., "development", "test", "production")
    APP_ENV: str = os.getenv("APP_ENV") or "development"

    # SQLAlchemy database URL; defaults to local SQLite (or /tmp on Vercel)
    DATABASE_URL: str = _normalize_database_url(
        os.getenv("DATABASE_URL") or _default_database_url()
    )

    # Optional server-side secret pepper mixed into passwords before hashing.
    # Must be supplied via environment variables in production.
    PASSWORD_PEPPER: str = os.getenv("PASSWORD_PEPPER", "")


# Singleton settings instance imported across the application
settings = Settings()
