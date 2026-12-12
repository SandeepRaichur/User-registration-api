"""
tests/test_auth.py
------------------
Pytest suite covering real-world authentication and password recovery flows:
- Confirm password validation on register and update
- POST /api/v1/login (case-insensitive email, Argon2id verification, 401 masking)
- POST /api/v1/forgot-password (anti-enumeration, SHA-256 token storage)
- POST /api/v1/reset-password (single-use, expiry, password policy, confirm match)
"""

from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import PasswordResetToken
from app.security import hash_reset_token

REGISTER_URL = "/api/v1/register"
LOGIN_URL = "/api/v1/login"
FORGOT_URL = "/api/v1/forgot-password"
RESET_URL = "/api/v1/reset-password"
USERS_URL = "/api/v1/users"


def _assert_standard_error(body: dict, expected_code: str) -> None:
    """Assert that an error response matches the required standard structure."""
    assert "error" in body
    err = body["error"]
    assert err["code"] == expected_code
    assert isinstance(err["message"], str) and len(err["message"]) > 0
    assert isinstance(err["details"], list)


def _register(
    client: TestClient,
    full_name: str = "Riya Sharma",
    email: str = "riya@example.com",
    password: str = "R1ya!Pass99",
    confirm_password: str | None = "R1ya!Pass99",
) -> dict:
    """Helper to register a user with optional confirm_password."""
    payload = {"full_name": full_name, "email": email, "password": password}
    if confirm_password is not None:
        payload["confirm_password"] = confirm_password
    resp = client.post(REGISTER_URL, json=payload)
    assert resp.status_code == 201
    return resp.json()


# ---------------------------------------------------------------------------
# Confirm Password
# ---------------------------------------------------------------------------


def test_register_confirm_password_mismatch_returns_422(client: TestClient) -> None:
    """Supplying mismatched confirm_password on registration returns 422."""
    resp = client.post(
        REGISTER_URL,
        json={
            "full_name": "Riya Sharma",
            "email": "riya@example.com",
            "password": "R1ya!Pass99",
            "confirm_password": "Different!Pass99",
        },
    )
    assert resp.status_code == 422
    _assert_standard_error(resp.json(), "VALIDATION_ERROR")


def test_update_confirm_password_validation(client: TestClient) -> None:
    """PATCH rejects mismatched confirm_password or confirm_password without password."""
    user = _register(client)

    mismatch = client.patch(
        f"{USERS_URL}/{user['id']}",
        json={"password": "N3w!Pass123", "confirm_password": "Other!Pass123"},
    )
    assert mismatch.status_code == 422
    _assert_standard_error(mismatch.json(), "VALIDATION_ERROR")

    missing_pw = client.patch(
        f"{USERS_URL}/{user['id']}",
        json={"confirm_password": "N3w!Pass123"},
    )
    assert missing_pw.status_code == 422
    _assert_standard_error(missing_pw.json(), "VALIDATION_ERROR")


# ---------------------------------------------------------------------------
# Sign In (POST /api/v1/login)
# ---------------------------------------------------------------------------


def test_login_success_case_insensitive_email(client: TestClient) -> None:
    """Valid credentials return 200 OK with user profile (no password/hash)."""
    user = _register(client)
    resp = client.post(
        LOGIN_URL,
        json={"email": "  RIYA@EXAMPLE.COM ", "password": "R1ya!Pass99"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["message"] == "Login successful."
    assert data["user"] == user
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]


def test_login_wrong_password_or_unknown_email_returns_identical_401(
    client: TestClient,
) -> None:
    """Wrong password and unknown email both return identical generic 401 responses."""
    _register(client)

    bad_pw = client.post(
        LOGIN_URL,
        json={"email": "riya@example.com", "password": "Wrong!Password1"},
    )
    unknown_email = client.post(
        LOGIN_URL,
        json={"email": "nobody@example.com", "password": "R1ya!Pass99"},
    )

    assert bad_pw.status_code == 401
    assert unknown_email.status_code == 401
    _assert_standard_error(bad_pw.json(), "INVALID_CREDENTIALS")
    assert bad_pw.json() == unknown_email.json()


# ---------------------------------------------------------------------------
# Forgot Password & Reset Password
# ---------------------------------------------------------------------------


def test_forgot_password_anti_enumeration_and_hashed_token_storage(
    client: TestClient, db_session: Session
) -> None:
    """
    Forgot-password returns 200 for both known and unknown emails, and stores
    only the SHA-256 hash of the reset token in the database.
    """
    user = _register(client)

    unknown = client.post(FORGOT_URL, json={"email": "unknown@example.com"})
    assert unknown.status_code == 200
    assert unknown.json()["demo_reset_token"] is None

    known = client.post(FORGOT_URL, json={"email": "RIYA@example.com"})
    assert known.status_code == 200
    body = known.json()
    assert body["message"] == unknown.json()["message"]
    raw_token = body["demo_reset_token"]
    assert isinstance(raw_token, str) and len(raw_token) > 20

    stored = db_session.scalar(
        select(PasswordResetToken).where(PasswordResetToken.user_id == user["id"])
    )
    assert stored is not None
    assert stored.token_hash != raw_token
    assert stored.token_hash == hash_reset_token(raw_token)
    assert stored.used is False


def test_reset_password_full_flow_and_single_use(client: TestClient) -> None:
    """Resetting password invalidates old password, allows new login, and burns token."""
    _register(client)

    forgot = client.post(FORGOT_URL, json={"email": "riya@example.com"})
    token = forgot.json()["demo_reset_token"]

    reset = client.post(
        RESET_URL,
        json={
            "token": token,
            "new_password": "Updated!Pass88",
            "confirm_password": "Updated!Pass88",
        },
    )
    assert reset.status_code == 200
    assert reset.json()["message"] == "Password has been reset successfully."

    # Old password no longer works; new password does
    assert client.post(LOGIN_URL, json={"email": "riya@example.com", "password": "R1ya!Pass99"}).status_code == 401
    assert client.post(LOGIN_URL, json={"email": "riya@example.com", "password": "Updated!Pass88"}).status_code == 200

    # Reusing the same token must fail with 400
    reuse = client.post(
        RESET_URL,
        json={
            "token": token,
            "new_password": "Another!Pass77",
            "confirm_password": "Another!Pass77",
        },
    )
    assert reuse.status_code == 400
    _assert_standard_error(reuse.json(), "INVALID_OR_EXPIRED_TOKEN")


def test_new_forgot_request_invalidates_previous_token(client: TestClient) -> None:
    """Requesting a second reset token invalidates any earlier unused token."""
    _register(client)
    first_token = client.post(FORGOT_URL, json={"email": "riya@example.com"}).json()["demo_reset_token"]
    second_token = client.post(FORGOT_URL, json={"email": "riya@example.com"}).json()["demo_reset_token"]
    assert first_token != second_token

    old_attempt = client.post(
        RESET_URL,
        json={
            "token": first_token,
            "new_password": "Updated!Pass88",
            "confirm_password": "Updated!Pass88",
        },
    )
    assert old_attempt.status_code == 400
    _assert_standard_error(old_attempt.json(), "INVALID_OR_EXPIRED_TOKEN")

    new_attempt = client.post(
        RESET_URL,
        json={
            "token": second_token,
            "new_password": "Updated!Pass88",
            "confirm_password": "Updated!Pass88",
        },
    )
    assert new_attempt.status_code == 200


def test_expired_reset_token_returns_400(client: TestClient, db_session: Session) -> None:
    """An expired reset token is rejected with 400 INVALID_OR_EXPIRED_TOKEN."""
    _register(client)
    token = client.post(FORGOT_URL, json={"email": "riya@example.com"}).json()["demo_reset_token"]

    record = db_session.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_reset_token(token))
    )
    assert record is not None
    record.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_session.commit()

    resp = client.post(
        RESET_URL,
        json={
            "token": token,
            "new_password": "Updated!Pass88",
            "confirm_password": "Updated!Pass88",
        },
    )
    assert resp.status_code == 400
    _assert_standard_error(resp.json(), "INVALID_OR_EXPIRED_TOKEN")


def test_reset_password_mismatch_or_weak_returns_422(client: TestClient) -> None:
    """Mismatched confirm_password or weak new_password returns 422."""
    _register(client)
    token = client.post(FORGOT_URL, json={"email": "riya@example.com"}).json()["demo_reset_token"]

    mismatch = client.post(
        RESET_URL,
        json={
            "token": token,
            "new_password": "Updated!Pass88",
            "confirm_password": "Mismatch!Pass88",
        },
    )
    assert mismatch.status_code == 422
    _assert_standard_error(mismatch.json(), "VALIDATION_ERROR")

    weak = client.post(
        RESET_URL,
        json={
            "token": token,
            "new_password": "weak",
            "confirm_password": "weak",
        },
    )
    assert weak.status_code == 422
    _assert_standard_error(weak.json(), "VALIDATION_ERROR")


def test_delete_user_cascades_reset_tokens(client: TestClient, db_session: Session) -> None:
    """Deleting a user also removes their pending password reset tokens."""
    user = _register(client)
    client.post(FORGOT_URL, json={"email": "riya@example.com"})
    assert db_session.scalar(select(PasswordResetToken).where(PasswordResetToken.user_id == user["id"])) is not None

    del_resp = client.delete(f"{USERS_URL}/{user['id']}")
    assert del_resp.status_code == 200
    assert db_session.scalar(select(PasswordResetToken).where(PasswordResetToken.user_id == user["id"])) is None
