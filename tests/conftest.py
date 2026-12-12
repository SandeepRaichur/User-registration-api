"""
tests/conftest.py
-----------------
Pytest fixtures providing an isolated in-memory SQLite database per test
function and a FastAPI TestClient wired to that isolated database.
This guarantees tests never touch the local `users.db` file and never
leak state between test cases.
"""

from collections.abc import Generator
import os
import pytest

# Force tests to use an isolated in-memory SQLite engine during app startup,
# even when a local `.env` points to a remote Neon Postgres database.
os.environ["DATABASE_URL"] = "sqlite:///:memory:"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """
    Create a fresh in-memory SQLite database for a single test, yield a
    SQLAlchemy Session, and tear everything down after the test finishes.
    """
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )
    TestingSessionLocal = sessionmaker(
        bind=engine, autocommit=False, autoflush=False, class_=Session
    )
    Base.metadata.create_all(bind=engine)

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """
    Provide a FastAPI TestClient whose `get_db` dependency is overridden to
    use the isolated `db_session` fixture.
    """
    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app, raise_server_exceptions=False) as test_client:
        yield test_client
    app.dependency_overrides.clear()
