"""
tests/test_users.py
-------------------
Pytest suite covering the user management CRUD endpoints:
- GET    /api/v1/users           (list + pagination + validation)
- GET    /api/v1/users/{user_id} (get by ID + 404)
- PATCH  /api/v1/users/{user_id} (partial update, re-hash, 409 conflict, 422 validation, 404)
- DELETE /api/v1/users/{user_id} (delete + verify removal + 404)
"""

from unittest.mock import patch
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import User
from app.security import verify_password

REGISTER_URL = "/api/v1/register"
USERS_URL = "/api/v1/users"


def _assert_standard_error(body: dict, expected_code: str) -> None:
    """Assert that an error response matches the required standard structure."""
    assert "error" in body
    err = body["error"]
    assert err["code"] == expected_code
    assert isinstance(err["message"], str) and len(err["message"]) > 0
    assert isinstance(err["details"], list)
    for detail in err["details"]:
        assert "field" in detail
        assert "issue" in detail


def _create_user(
    client: TestClient,
    full_name: str = "Alice Johnson",
    email: str = "alice@example.com",
    password: str = "S3cure!Password",
) -> dict:
    """Helper to register a user via the API and return the JSON payload."""
    resp = client.post(
        REGISTER_URL,
        json={"full_name": full_name, "email": email, "password": password},
    )
    assert resp.status_code == 201
    return resp.json()


# ---------------------------------------------------------------------------
# List & Get Users
# ---------------------------------------------------------------------------


def test_list_users_empty(client: TestClient) -> None:
    """GET /api/v1/users returns [] when no users exist."""
    resp = client.get(USERS_URL)
    assert resp.status_code == 200
    assert resp.json() == []


def test_list_users_and_pagination(client: TestClient) -> None:
    """GET /api/v1/users returns users without password fields and supports skip/limit."""
    u1 = _create_user(client, "User One", "u1@example.com")
    u2 = _create_user(client, "User Two", "u2@example.com")
    u3 = _create_user(client, "User Three", "u3@example.com")

    all_resp = client.get(USERS_URL)
    assert all_resp.status_code == 200
    items = all_resp.json()
    assert [u["id"] for u in items] == [u1["id"], u2["id"], u3["id"]]
    for item in items:
        assert "password" not in item
        assert "password_hash" not in item

    page_resp = client.get(f"{USERS_URL}?skip=1&limit=1")
    assert page_resp.status_code == 200
    assert [u["id"] for u in page_resp.json()] == [u2["id"]]


def test_list_users_invalid_pagination_returns_422(client: TestClient) -> None:
    """Negative skip or out-of-range limit returns standardized 422 VALIDATION_ERROR."""
    resp = client.get(f"{USERS_URL}?skip=-1&limit=0")
    assert resp.status_code == 422
    _assert_standard_error(resp.json(), "VALIDATION_ERROR")


def test_get_user_by_id_success(client: TestClient) -> None:
    """GET /api/v1/users/{user_id} returns the matching user without password data."""
    created = _create_user(client)
    resp = client.get(f"{USERS_URL}/{created['id']}")
    assert resp.status_code == 200
    data = resp.json()
    assert data == created
    assert "password" not in data
    assert "password_hash" not in data


def test_get_user_not_found_returns_404(client: TestClient) -> None:
    """GET /api/v1/users/{user_id} returns 404 USER_NOT_FOUND for unknown ID."""
    resp = client.get(f"{USERS_URL}/00000000-0000-0000-0000-000000000000")
    assert resp.status_code == 404
    _assert_standard_error(resp.json(), "USER_NOT_FOUND")


# ---------------------------------------------------------------------------
# Update User
# ---------------------------------------------------------------------------


def test_update_user_partial_fields_and_password_rehash(
    client: TestClient, db_session: Session
) -> None:
    """PATCH updates name, normalizes email, and re-hashes password with Argon2id."""
    created = _create_user(client, "Alice Old", "alice@example.com", "Old!Pass123")

    resp = client.patch(
        f"{USERS_URL}/{created['id']}",
        json={
            "full_name": "  Alice New  ",
            "email": "  ALICE.NEW@Example.COM ",
            "password": "New!Pass456",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == created["id"]
    assert data["full_name"] == "Alice New"
    assert data["email"] == "alice.new@example.com"
    assert "password" not in data
    assert "password_hash" not in data

    db_user = db_session.scalar(select(User).where(User.id == created["id"]))
    assert db_user is not None
    assert db_user.password_hash.startswith("$argon2id$")
    assert verify_password("New!Pass456", db_user.password_hash) is True
    assert verify_password("Old!Pass123", db_user.password_hash) is False


def test_update_user_same_email_case_variant_succeeds(client: TestClient) -> None:
    """Updating a user with their own email (different case) does not raise 409."""
    created = _create_user(client, "Alice", "alice@example.com")
    resp = client.patch(
        f"{USERS_URL}/{created['id']}",
        json={"email": "ALICE@EXAMPLE.COM"},
    )
    assert resp.status_code == 200
    assert resp.json()["email"] == "alice@example.com"


def test_update_user_duplicate_email_returns_409(client: TestClient) -> None:
    """Updating email to one owned by another user returns 409 EMAIL_ALREADY_EXISTS."""
    u1 = _create_user(client, "User One", "u1@example.com")
    _create_user(client, "User Two", "u2@example.com")

    resp = client.patch(
        f"{USERS_URL}/{u1['id']}",
        json={"email": "U2@example.com"},
    )
    assert resp.status_code == 409
    _assert_standard_error(resp.json(), "EMAIL_ALREADY_EXISTS")


def test_update_user_race_condition_integrity_error_returns_409(
    client: TestClient, db_session: Session
) -> None:
    """Simulated IntegrityError during update commit returns 409 EMAIL_ALREADY_EXISTS."""
    created = _create_user(client, "Race User", "race1@example.com")
    with patch.object(
        db_session,
        "commit",
        side_effect=IntegrityError("UPDATE users ...", {}, Exception("UNIQUE constraint failed")),
    ):
        resp = client.patch(
            f"{USERS_URL}/{created['id']}",
            json={"email": "race2@example.com"},
        )
    assert resp.status_code == 409
    _assert_standard_error(resp.json(), "EMAIL_ALREADY_EXISTS")


def test_update_user_validation_errors_return_422(client: TestClient) -> None:
    """Empty body, explicit null, weak password, and extra fields return 422."""
    created = _create_user(client)

    for bad_payload in (
        {},
        {"full_name": None},
        {"password": "weak"},
        {"email": "bad-email"},
        {"full_name": "Alice", "role": "admin"},
    ):
        resp = client.patch(f"{USERS_URL}/{created['id']}", json=bad_payload)
        assert resp.status_code == 422
        _assert_standard_error(resp.json(), "VALIDATION_ERROR")


def test_update_user_not_found_returns_404(client: TestClient) -> None:
    """PATCH on a nonexistent user ID returns 404 USER_NOT_FOUND."""
    resp = client.patch(
        f"{USERS_URL}/00000000-0000-0000-0000-000000000000",
        json={"full_name": "Ghost User"},
    )
    assert resp.status_code == 404
    _assert_standard_error(resp.json(), "USER_NOT_FOUND")


# ---------------------------------------------------------------------------
# Delete User
# ---------------------------------------------------------------------------


def test_delete_user_success_and_removal(client: TestClient, db_session: Session) -> None:
    """DELETE removes the user from DB and subsequent GET returns 404."""
    created = _create_user(client)

    del_resp = client.delete(f"{USERS_URL}/{created['id']}")
    assert del_resp.status_code == 200
    assert del_resp.json() == {
        "id": created["id"],
        "message": "User deleted successfully.",
    }

    assert db_session.scalar(select(User).where(User.id == created["id"])) is None

    get_resp = client.get(f"{USERS_URL}/{created['id']}")
    assert get_resp.status_code == 404
    _assert_standard_error(get_resp.json(), "USER_NOT_FOUND")


def test_delete_user_not_found_returns_404(client: TestClient) -> None:
    """DELETE on a nonexistent user ID returns 404 USER_NOT_FOUND."""
    resp = client.delete(f"{USERS_URL}/00000000-0000-0000-0000-000000000000")
    assert resp.status_code == 404
    _assert_standard_error(resp.json(), "USER_NOT_FOUND")


def test_frontend_root_serves_html(client: TestClient) -> None:
    """GET / serves the frontend HTML page with HTTP 200."""
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers.get("content-type", "")
    assert "User Registration" in resp.text


def test_default_database_url_uses_tmp_on_vercel(monkeypatch) -> None:
    """`_default_database_url()` uses /tmp when VERCEL is set and local file otherwise."""
    from app.config import _default_database_url

    monkeypatch.delenv("VERCEL", raising=False)
    assert _default_database_url() == "sqlite:///./users.db"

    monkeypatch.setenv("VERCEL", "1")
    assert _default_database_url() == "sqlite:////tmp/users.db"


def test_normalize_database_url_converts_postgres_scheme() -> None:
    """`_normalize_database_url()` converts Postgres URLs to `postgresql+pg8000://`."""
    from app.config import _normalize_database_url

    assert (
        _normalize_database_url("postgres://user:pass@host/db")
        == "postgresql+pg8000://user:pass@host/db"
    )
    assert (
        _normalize_database_url(
            "postgresql://user:pass@host/db?sslmode=require&channel_binding=require"
        )
        == "postgresql+pg8000://user:pass@host/db"
    )
    assert (
        _normalize_database_url("postgresql+pg8000://user:pass@host/db")
        == "postgresql+pg8000://user:pass@host/db"
    )

