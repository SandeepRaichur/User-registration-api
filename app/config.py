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


@dataclass(frozen=True)
class Settings:
    """Immutable container for application-wide configuration settings."""

    # Current runtime environment (e.g., "development", "test", "production")
    APP_ENV: str = os.getenv("APP_ENV", "development")

    # SQLAlchemy database URL; defaults to a local SQLite file for prototype use
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./users.db")

    # Optional server-side secret pepper mixed into passwords before hashing.
    # Must be supplied via environment variables in production.
    PASSWORD_PEPPER: str = os.getenv("PASSWORD_PEPPER", "")


# Singleton settings instance imported across the application
settings = Settings()
