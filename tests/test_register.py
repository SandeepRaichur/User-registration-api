"""
tests/test_register.py
----------------------
Comprehensive pytest suite for the User Registration API covering:
- Health check endpoint
- Happy-path registration (201 Created, no password/hash in response, DB hash check)
- Validation errors (422 Unprocessable Entity + standard error format)
- Boundary conditions (min/max lengths for password, full_name, email, whitespace)
- Business rules (duplicate email, case-insensitive uniqueness, repeated requests, race condition)
- Security (unique Argon2id salt per user, 500 internal error masking)
"""

from datetime import datetime
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import User
from app.security import verify_password

REGISTER_URL = "/api/v1/register"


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


# ---------------------------------------------------------------------------
# Health Check
# ---------------------------------------------------------------------------

def test_health_check(client: TestClient) -> None:
    """GET /health returns 200 OK with status='ok'."""
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


# ---------------------------------------------------------------------------
# Success Cases
# ---------------------------------------------------------------------------

def test_register_success(client: TestClient, db_session: Session) -> None:
    """
    Valid registration returns 201 Created, omits password/hash from response,
    and stores a valid Argon2id hash in the database.
    """
    payload = {
        "full_name": "Alice Johnson",
        "email": "alice@example.com",
        "password": "S3cure!Password",
    }
    resp = client.post(REGISTER_URL, json=payload)
    assert resp.status_code == 201

    data = resp.json()
    assert "id" in data and len(data["id"]) > 0
    assert data["full_name"] == "Alice Johnson"
    assert data["email"] == "alice@example.com"
    assert "created_at" in data
    # Verify ISO-8601 timestamp parses cleanly
    datetime.fromisoformat(data["created_at"])

    # Password and hash must NEVER appear in the response
    assert "password" not in data
    assert "password_hash" not in data

    # Verify DB persistence and Argon2id hashing
    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None
    assert user.password_hash != payload["password"]
    assert user.password_hash.startswith("$argon2id$")
    assert verify_password(payload["password"], user.password_hash) is True


# ---------------------------------------------------------------------------
# Invalid Input Cases (422 VALIDATION_ERROR)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"email": "a@example.com", "password": "S3cure!Password"},
        {"full_name": "Alice", "password": "S3cure!Password"},
        {"full_name": "Alice", "email": "a@example.com"},
    ],
    ids=["empty_body", "missing_full_name", "missing_email", "missing_password"],
)
def test_missing_required_fields(client: TestClient, payload: dict) -> None:
    """Missing required fields return 422 with standard VALIDATION_ERROR format."""
    resp = client.post(REGISTER_URL, json=payload)
    assert resp.status_code == 422
    _assert_standard_error(resp.json(), "VALIDATION_ERROR")


@pytest.mark.parametrize(
    "bad_email",
    ["not-an-email", "alice@", "@example.com", "alice@.com", "alice example@test.com"],
)
def test_invalid_email_format(client: TestClient, bad_email: str) -> None:
    """Malformed emails return 422 VALIDATION_ERROR."""
    resp = client.post(
        REGISTER_URL,
        json={
            "full_name": "Alice Johnson",
            "email": bad_email,
            "password": "S3cure!Password",
        },
    )
    assert resp.status_code == 422
    body = resp.json()
    _assert_standard_error(body, "VALIDATION_ERROR")
    assert any(d["field"] == "email" for d in body["error"]["details"])


@pytest.mark.parametrize(
    "weak_password",
    [
        "alllower1!",       # missing uppercase
        "ALLUPPER1!",       # missing lowercase
        "NoDigitsHere!",    # missing digit
        "NoSpecialChar1",   # missing special character
        " S3cure!Pass",     # leading whitespace
        "S3cure!Pass ",     # trailing whitespace
        "   ",              # whitespace only
    ],
    ids=[
        "no_upper",
        "no_lower",
        "no_digit",
        "no_special",
        "leading_space",
        "trailing_space",
        "spaces_only",
    ],
)
def test_weak_or_whitespace_password(client: TestClient, weak_password: str) -> None:
    """Passwords violating complexity or whitespace rules return 422."""
    resp = client.post(
        REGISTER_URL,
        json={
            "full_name": "Alice Johnson",
            "email": "alice@example.com",
            "password": weak_password,
        },
    )
    assert resp.status_code == 422
    body = resp.json()
    _assert_standard_error(body, "VALIDATION_ERROR")
    assert any(d["field"] == "password" for d in body["error"]["details"])
    assert weak_password not in resp.text


@pytest.mark.parametrize("bad_name", ["", "   ", "\t\n"])
def test_empty_full_name(client: TestClient, bad_name: str) -> None:
    """Empty or whitespace-only full_name returns 422."""
    resp = client.post(
        REGISTER_URL,
        json={
            "full_name": bad_name,
            "email": "alice@example.com",
            "password": "S3cure!Password",
        },
    )
    assert resp.status_code == 422
    _assert_standard_error(resp.json(), "VALIDATION_ERROR")


def test_extra_unknown_fields_rejected(client: TestClient) -> None:
    """Unknown/extra JSON fields are rejected with 422 VALIDATION_ERROR."""
    resp = client.post(
        REGISTER_URL,
        json={
            "full_name": "Alice Johnson",
            "email": "alice@example.com",
            "password": "S3cure!Password",
            "role": "admin",
        },
    )
    assert resp.status_code == 422
    body = resp.json()
    _assert_standard_error(body, "VALIDATION_ERROR")
    assert any("role" in d["field"] for d in body["error"]["details"])


# ---------------------------------------------------------------------------
# Boundary Cases
# ---------------------------------------------------------------------------

def test_password_length_boundaries(client: TestClient) -> None:
    """Password of 8 and 64 chars pass; 7 and 65 chars fail with 422."""
    # Exactly 8 chars -> 201
    resp_8 = client.post(
        REGISTER_URL,
        json={"full_name": "User Eight", "email": "p8@example.com", "password": "Aa1!abcd"},
    )
    assert resp_8.status_code == 201

    # Exactly 64 chars -> 201
    pw_64 = "Aa1!" + "x" * 60
    assert len(pw_64) == 64
    resp_64 = client.post(
        REGISTER_URL,
        json={"full_name": "User SixtyFour", "email": "p64@example.com", "password": pw_64},
    )
    assert resp_64.status_code == 201

    # 7 chars -> 422
    resp_7 = client.post(
        REGISTER_URL,
        json={"full_name": "User Seven", "email": "p7@example.com", "password": "Aa1!abc"},
    )
    assert resp_7.status_code == 422
    _assert_standard_error(resp_7.json(), "VALIDATION_ERROR")

    # 65 chars -> 422
    pw_65 = "Aa1!" + "x" * 61
    assert len(pw_65) == 65
    resp_65 = client.post(
        REGISTER_URL,
        json={"full_name": "User SixtyFive", "email": "p65@example.com", "password": pw_65},
    )
    assert resp_65.status_code == 422
    _assert_standard_error(resp_65.json(), "VALIDATION_ERROR")


def test_full_name_length_boundaries(client: TestClient) -> None:
    """full_name of 2 and 100 chars pass; 1 and 101 chars fail with 422."""
    # Exactly 2 chars -> 201
    resp_2 = client.post(
        REGISTER_URL,
        json={"full_name": "Al", "email": "n2@example.com", "password": "S3cure!Password"},
    )
    assert resp_2.status_code == 201

    # Exactly 100 chars -> 201
    resp_100 = client.post(
        REGISTER_URL,
        json={"full_name": "A" * 100, "email": "n100@example.com", "password": "S3cure!Password"},
    )
    assert resp_100.status_code == 201

    # 1 char -> 422
    resp_1 = client.post(
        REGISTER_URL,
        json={"full_name": "A", "email": "n1@example.com", "password": "S3cure!Password"},
    )
    assert resp_1.status_code == 422
    _assert_standard_error(resp_1.json(), "VALIDATION_ERROR")

    # 101 chars -> 422
    resp_101 = client.post(
        REGISTER_URL,
        json={"full_name": "A" * 101, "email": "n101@example.com", "password": "S3cure!Password"},
    )
    assert resp_101.status_code == 422
    _assert_standard_error(resp_101.json(), "VALIDATION_ERROR")


def test_email_max_length_boundary(client: TestClient) -> None:
    """Email of 254 chars passes; 255 chars fails with 422."""
    # Construct a valid 254-char email: 63-char local + "@" + 190-char domain
    # Domain labels must each be <= 63 chars: e.g. 60 + "." + 60 + "." + 64? Wait: each label <= 63
    domain = f"{'a' * 60}.{'b' * 60}.{'c' * 62}.com"  # 60+1+60+1+62+4 = 188 chars
    local_len_254 = 254 - 1 - len(domain)  # 254 - 1 - 188 = 65 -> local part max is 64 in RFC!
    # So use a slightly longer valid domain (190 chars) and 63-char local part:
    domain_190 = f"{'a' * 61}.{'b' * 61}.{'c' * 62}.com"  # 61+1+61+1+62+4 = 190 chars
    email_254 = f"{'u' * 63}@{domain_190}"
    assert len(email_254) == 254

    resp_254 = client.post(
        REGISTER_URL,
        json={"full_name": "Max Email", "email": email_254, "password": "S3cure!Password"},
    )
    assert resp_254.status_code == 201

    email_255 = f"{'u' * 64}@{domain_190}"
    assert len(email_255) == 255
    resp_255 = client.post(
        REGISTER_URL,
        json={"full_name": "Too Long Email", "email": email_255, "password": "S3cure!Password"},
    )
    assert resp_255.status_code == 422
    _assert_standard_error(resp_255.json(), "VALIDATION_ERROR")


def test_whitespace_padded_inputs_are_trimmed_and_normalized(client: TestClient) -> None:
    """Leading/trailing whitespace on full_name and email is trimmed; email is lowercased."""
    resp = client.post(
        REGISTER_URL,
        json={
            "full_name": "   Alice Johnson   ",
            "email": "   Alice.Johnson@Example.COM   ",
            "password": "S3cure!Password",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["full_name"] == "Alice Johnson"
    assert data["email"] == "alice.johnson@example.com"


# ---------------------------------------------------------------------------
# Business Rule Cases (409 EMAIL_ALREADY_EXISTS)
# ---------------------------------------------------------------------------

def test_duplicate_email_returns_409(client: TestClient) -> None:
    """Registering with an already-used email returns 409 Conflict."""
    payload = {
        "full_name": "Alice Johnson",
        "email": "alice@example.com",
        "password": "S3cure!Password",
    }
    first = client.post(REGISTER_URL, json=payload)
    assert first.status_code == 201

    second = client.post(
        REGISTER_URL,
        json={
            "full_name": "Another Person",
            "email": "alice@example.com",
            "password": "D1fferent!Pass",
        },
    )
    assert second.status_code == 409
    _assert_standard_error(second.json(), "EMAIL_ALREADY_EXISTS")


def test_duplicate_email_case_insensitive_returns_409(client: TestClient) -> None:
    """Email uniqueness is case-insensitive (A@x.com vs a@x.com -> 409)."""
    first = client.post(
        REGISTER_URL,
        json={"full_name": "User One", "email": "A@x.com", "password": "S3cure!Password"},
    )
    assert first.status_code == 201
    assert first.json()["email"] == "a@x.com"

    second = client.post(
        REGISTER_URL,
        json={"full_name": "User Two", "email": "a@x.com", "password": "S3cure!Password"},
    )
    assert second.status_code == 409
    _assert_standard_error(second.json(), "EMAIL_ALREADY_EXISTS")


def test_repeated_identical_request_idempotency(client: TestClient) -> None:
    """Repeating the exact same request twice returns 201 then 409."""
    payload = {
        "full_name": "Repeat User",
        "email": "repeat@example.com",
        "password": "S3cure!Password",
    }
    first = client.post(REGISTER_URL, json=payload)
    assert first.status_code == 201

    second = client.post(REGISTER_URL, json=payload)
    assert second.status_code == 409
    _assert_standard_error(second.json(), "EMAIL_ALREADY_EXISTS")


def test_race_condition_integrity_error_returns_409(
    client: TestClient, db_session: Session
) -> None:
    """
    Simulate a concurrent race condition where `db.commit()` raises IntegrityError
    even after the initial SELECT check passed; API must return 409 Conflict.
    """
    with patch.object(
        db_session,
        "commit",
        side_effect=IntegrityError("INSERT INTO users ...", {}, Exception("UNIQUE constraint failed")),
    ):
        resp = client.post(
            REGISTER_URL,
            json={
                "full_name": "Race User",
                "email": "race@example.com",
                "password": "S3cure!Password",
            },
        )
    assert resp.status_code == 409
    _assert_standard_error(resp.json(), "EMAIL_ALREADY_EXISTS")


# ---------------------------------------------------------------------------
# Security Cases
# ---------------------------------------------------------------------------

def test_same_password_produces_different_hashes(
    client: TestClient, db_session: Session
) -> None:
    """Two users registering with the exact same password get distinct salted hashes."""
    shared_password = "Same!Password123"
    r1 = client.post(
        REGISTER_URL,
        json={"full_name": "User One", "email": "u1@example.com", "password": shared_password},
    )
    r2 = client.post(
        REGISTER_URL,
        json={"full_name": "User Two", "email": "u2@example.com", "password": shared_password},
    )
    assert r1.status_code == 201
    assert r2.status_code == 201

    u1 = db_session.scalar(select(User).where(User.email == "u1@example.com"))
    u2 = db_session.scalar(select(User).where(User.email == "u2@example.com"))
    assert u1 is not None and u2 is not None
    assert u1.password_hash != u2.password_hash
    assert verify_password(shared_password, u1.password_hash)
    assert verify_password(shared_password, u2.password_hash)


def test_unhandled_exception_returns_500_without_leaking_details(client: TestClient) -> None:
    """Unexpected server exceptions return 500 INTERNAL_ERROR with no stack trace leak."""
    with patch("app.routers.register.register_user", side_effect=RuntimeError("secret db detail")):
        resp = client.post(
            REGISTER_URL,
            json={
                "full_name": "Crash User",
                "email": "crash@example.com",
                "password": "S3cure!Password",
            },
        )
    assert resp.status_code == 500
    body = resp.json()
    _assert_standard_error(body, "INTERNAL_ERROR")
    assert "secret db detail" not in resp.text
    assert "Traceback" not in resp.text
