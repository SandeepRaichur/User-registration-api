# Implementation Notes

## 1. Approach
The API was designed with a clean layered architecture separating HTTP routing, input validation, business logic, persistence, and security:
- **Router (`app/routers/register.py`)**: Defines HTTP methods, status codes, and OpenAPI response contracts.
- **Schemas (`app/schemas.py`)**: Enforces strict Pydantic v2 validation, trimming, normalization, and `extra="forbid"` before business logic runs.
- **Service (`app/services/user_service.py`)**: Coordinates duplicate email checks, password hashing, database persistence, and `IntegrityError` handling.
- **Security (`app/security.py`)**: Isolates Argon2id hashing and optional peppering.
- **Errors (`app/errors.py`)**: Normalizes all `422`, `409`, and `500` errors into a single predictable JSON structure.

---

## 2. Tool & Library Choices
| Choice | Rationale |
| :--- | :--- |
| **FastAPI** | High-performance ASGI framework with native Pydantic v2 integration, dependency injection (`Depends(get_db)`), and automatic OpenAPI documentation. |
| **Pydantic v2 (`EmailStr`)** | Fast Rust-backed validation (`pydantic-core`), RFC-aware email validation, and clean `BeforeValidator` / `field_validator` hooks. |
| **Argon2id (`argon2-cffi`)** | Winner of the Password Hashing Competition; memory-hard (64 MiB default) and resistant to both GPU cracking and side-channel attacks. Automatically generates a unique 16-byte random salt per hash. |
| **SQLAlchemy 2.x + SQLite** | Zero-setup relational persistence for a standalone prototype, with typed `Mapped` columns and easy migration path to PostgreSQL. |
| **pytest + httpx TestClient** | Fast, isolated in-memory database testing per test case without external server dependencies. |

---

## 3. Key Design Decisions
1. **UUIDv4 String Primary Keys (`id`)**: Avoids sequential integer enumeration attacks (revealing user count) while remaining SQLite-compatible.
2. **Case-Insensitive Email Uniqueness**: `UserRegisterRequest` trims whitespace and lowercases the *entire* email (both local part and domain) before the service layer sees it. The `users.email` column also carries a `UNIQUE` index.
3. **Race-Condition Safety**: Even though `user_service.py` performs a `SELECT` check first, concurrent requests could pass that check simultaneously. Wrapping `db.commit()` in `try ... except IntegrityError` ensures the second request rolls back cleanly and returns `409 Conflict` instead of `500`.
4. **Password Policy & No-Echo Guarantee**: Passwords are never trimmed (leading/trailing whitespace is explicitly rejected as invalid), never logged, and never returned in responses or validation error messages.
5. **Custom Global Exception Handlers**: FastAPI's default `422` format (`{"detail": [...]}`) is overridden in `app/errors.py` so every error (`422`, `409`, `500`) uses the unified `{"error": {"code", "message", "details"}}` contract.
6. **Optional `PASSWORD_PEPPER`**: Supported via environment variable (`settings.PASSWORD_PEPPER`) so deployments can add a server-side secret without changing code.

---

## 4. Security Considerations
- **No hardcoded secrets**: All configuration (`DATABASE_URL`, `APP_ENV`, `PASSWORD_PEPPER`) is loaded from environment variables via `python-dotenv`.
- **`.gitignore` protection**: `.env`, `*.db`, `__pycache__/`, and `.venv/` are excluded from Git.
- **No stack trace leaks**: Unhandled exceptions are caught by `unhandled_exception_handler` and return a generic `500 INTERNAL_ERROR` JSON response.

---

## 5. Limitations & Future Improvements
- **Rate Limiting**: Add IP/email-based rate limiting (e.g., `slowapi` or API gateway) to prevent registration spam and email enumeration.
- **Email Verification**: Send a time-limited verification token/link before activating newly registered accounts.
- **PostgreSQL + Alembic Migrations**: Swap `DATABASE_URL` to PostgreSQL (`psycopg`) with connection pooling and add Alembic for schema migrations in production.
- **Async Database Driver**: Move to `asyncpg` + `AsyncSession` for high-concurrency production workloads.
- **Structured JSON Logging**: Add request-ID correlation and structured JSON logs (scrubbing sensitive fields).
