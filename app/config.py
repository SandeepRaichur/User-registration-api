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
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from dotenv import load_dotenv

# Load variables from `.env` if present (does not overwrite existing OS env vars)
load_dotenv()


def _default_database_url() -> str:
    """Use writable /tmp SQLite on Vercel when no external DATABASE_URL is configured."""
    if os.getenv("VERCEL"):
        return "sqlite:////tmp/users.db"
    return "sqlite:///./users.db"


def _normalize_database_url(url: str) -> str:
    """
    Normalize Postgres URLs for SQLAlchemy's pure-Python `pg8000` driver and
    strip libpq-only query options (`sslmode`, `channel_binding`) that pg8000
    handles via `ssl_context` in `connect_args`.
    """
    if url.startswith("postgres://"):
        url = "postgresql+pg8000://" + url[len("postgres://"):]
    elif url.startswith("postgresql://"):
        url = "postgresql+pg8000://" + url[len("postgresql://"):]

    if url.startswith("postgresql+pg8000://"):
        parts = urlsplit(url)
        filtered_qs = [
            (k, v)
            for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if k not in ("sslmode", "channel_binding")
        ]
        url = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, urlencode(filtered_qs), parts.fragment)
        )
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
