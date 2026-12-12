"""
app/database.py
---------------
Configures the SQLAlchemy 2.x engine, session factory, and declarative base.
Provides the `get_db` FastAPI dependency to yield a scoped database session
per request and ensure it is always closed afterward.
"""

from collections.abc import Generator
import os
import ssl
from urllib.parse import urlsplit
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.config import settings


def _build_engine(database_url: str):
    """
    Create a SQLAlchemy engine.
    - SQLite uses `check_same_thread=False` for FastAPI's threadpool.
    - Cloud Postgres (`pg8000`) uses TLS (`ssl_context`) and `NullPool` on Vercel.
    """
    if database_url.startswith("sqlite"):
        return create_engine(
            database_url,
            connect_args={"check_same_thread": False},
            pool_pre_ping=True,
            future=True,
        )

    connect_args: dict = {}
    if database_url.startswith("postgresql+pg8000://"):
        host = urlsplit(database_url).hostname or ""
        if host not in ("localhost", "127.0.0.1"):
            connect_args["ssl_context"] = ssl.create_default_context()

    kwargs: dict = {
        "connect_args": connect_args,
        "pool_pre_ping": True,
        "future": True,
    }
    if os.getenv("VERCEL"):
        kwargs["poolclass"] = NullPool
    return create_engine(database_url, **kwargs)


# Primary database engine and session factory
engine = _build_engine(settings.DATABASE_URL)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False, class_=Session)


class Base(DeclarativeBase):
    """Base class for all SQLAlchemy ORM models."""
    pass


def get_db() -> Generator[Session, None, None]:
    """
    FastAPI dependency that yields a database session for a single request
    and guarantees the session is closed when the request finishes.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
