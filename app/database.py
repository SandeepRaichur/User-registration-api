"""
app/database.py
---------------
Configures the SQLAlchemy 2.x engine, session factory, and declarative base.
Provides the `get_db` FastAPI dependency to yield a scoped database session
per request and ensure it is always closed afterward.
"""

from collections.abc import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import settings


def _build_engine(database_url: str):
    """
    Create a SQLAlchemy engine.
    For SQLite, `check_same_thread=False` is required so FastAPI's threadpool
    can share the connection across request handling threads.
    """
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    return create_engine(
        database_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        future=True,
    )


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
