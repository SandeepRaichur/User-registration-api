"""
app/errors.py
-------------
Defines custom domain exceptions and global FastAPI exception handlers so that
EVERY error response (validation 422, conflict 409, internal 500) conforms to
the exact same structured JSON format:
{
  "error": {
    "code": "...",
    "message": "...",
    "details": [{ "field": "...", "issue": "..." }]
  }
}
"""

import logging
from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.schemas import ErrorBody, ErrorDetail, ErrorResponse

logger = logging.getLogger("user_registration_api")


class EmailAlreadyExistsError(Exception):
    """Raised when a registration or update attempt uses an email already in the database."""

    def __init__(self, email: str | None = None) -> None:
        self.email = email
        super().__init__("An account with this email already exists.")


class UserNotFoundError(Exception):
    """Raised when a requested user ID does not exist in the database."""

    def __init__(self, user_id: str | None = None) -> None:
        self.user_id = user_id
        super().__init__("User not found.")


class InvalidCredentialsError(Exception):
    """Raised when login email or password verification fails."""

    def __init__(self) -> None:
        super().__init__("Invalid email or password.")


class InvalidResetTokenError(Exception):
    """Raised when a password reset token is invalid, expired, or already used."""

    def __init__(self) -> None:
        super().__init__("Password reset token is invalid or has expired.")


def _build_error_response(
    status_code: int,
    code: str,
    message: str,
    details: list[ErrorDetail] | None = None,
) -> JSONResponse:
    """Construct a JSONResponse using the standardized ErrorResponse schema."""
    payload = ErrorResponse(
        error=ErrorBody(
            code=code,
            message=message,
            details=details or [],
        )
    )
    return JSONResponse(status_code=status_code, content=payload.model_dump())


def register_exception_handlers(app: FastAPI) -> None:
    """Attach all custom exception handlers to the FastAPI application."""

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """
        Convert FastAPI/Pydantic 422 RequestValidationError into the standard
        VALIDATION_ERROR format. Never echoes back raw password values.
        """
        details: list[ErrorDetail] = []
        for err in exc.errors():
            loc = err.get("loc", ())
            # Strip leading "body" / "query" / "path" wrapper from location tuple
            field_parts = [str(part) for part in loc if part not in ("body", "query", "path")]
            field_name = ".".join(field_parts) if field_parts else "request"

            issue = str(err.get("msg", "Invalid value."))
            if issue.startswith("Value error, "):
                issue = issue[len("Value error, "):]

            details.append(ErrorDetail(field=field_name, issue=issue))

        return _build_error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Request validation failed.",
            details=details,
        )

    @app.exception_handler(EmailAlreadyExistsError)
    async def email_conflict_handler(
        request: Request, exc: EmailAlreadyExistsError
    ) -> JSONResponse:
        """Handle duplicate email registrations or updates with HTTP 409 Conflict."""
        return _build_error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="EMAIL_ALREADY_EXISTS",
            message="A user with this email address already exists.",
            details=[
                ErrorDetail(
                    field="email",
                    issue="An account with this email already exists.",
                )
            ],
        )

    @app.exception_handler(UserNotFoundError)
    async def user_not_found_handler(
        request: Request, exc: UserNotFoundError
    ) -> JSONResponse:
        """Handle missing user lookups/updates/deletes with HTTP 404 Not Found."""
        return _build_error_response(
            status_code=status.HTTP_404_NOT_FOUND,
            code="USER_NOT_FOUND",
            message="User not found.",
            details=[
                ErrorDetail(
                    field="user_id",
                    issue="No user exists with the provided ID.",
                )
            ],
        )

    @app.exception_handler(InvalidCredentialsError)
    async def invalid_credentials_handler(
        request: Request, exc: InvalidCredentialsError
    ) -> JSONResponse:
        """Handle failed authentication with generic HTTP 401 Unauthorized."""
        return _build_error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_CREDENTIALS",
            message="Invalid email or password.",
            details=[],
        )

    @app.exception_handler(InvalidResetTokenError)
    async def invalid_reset_token_handler(
        request: Request, exc: InvalidResetTokenError
    ) -> JSONResponse:
        """Handle invalid, expired, or used reset tokens with HTTP 400 Bad Request."""
        return _build_error_response(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_OR_EXPIRED_TOKEN",
            message="Password reset token is invalid, expired, or already used.",
            details=[
                ErrorDetail(
                    field="token",
                    issue="Reset token is invalid, expired, or already used.",
                )
            ],
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        """
        Catch-all handler for unexpected server errors (HTTP 500).
        Logs only the exception type/path without leaking stack traces or
        sensitive request payloads to the API caller.
        """
        logger.error("Unhandled internal error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
        return _build_error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
            details=[],
        )
