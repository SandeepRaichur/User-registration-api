# User Registration API

A standalone, production-structured prototype for **user registration** built with **FastAPI**, **Pydantic v2**, **SQLAlchemy 2.x (SQLite)**, and **Argon2id** password hashing.

## Overview

This service exposes a focused registration endpoint (`POST /api/v1/register`) and a health check (`GET /health`). It:
1. **Validates & normalizes** incoming user data (strict field rules, rejects unknown fields).
2. **Hashes passwords** using **Argon2id** with a unique cryptographic salt per user (plus optional server-side pepper via `PASSWORD_PEPPER`).
3. **Enforces case-insensitive email uniqueness** at both the service layer and the SQLite database layer (`UNIQUE` constraint + `IntegrityError` race-condition handling).
4. **Returns consistent structured errors** across all `422`, `409`, and `500` responses without leaking sensitive data or stack traces.

---

## Project Structure

```text
user-registration-api/
├── app/
│   ├── __init__.py
│   ├── config.py               # Environment variable configuration
│   ├── database.py             # SQLAlchemy 2.x engine, session & Base
│   ├── errors.py               # Custom exceptions & global JSON error handlers
│   ├── main.py                 # FastAPI app entrypoint & GET /health
│   ├── models.py               # User ORM model (UUID PK, unique email, hash)
│   ├── security.py             # Argon2id password hashing & verification
│   ├── schemas.py              # Pydantic v2 request/response/error schemas
│   ├── routers/
│   │   ├── __init__.py
│   │   └── register.py         # POST /api/v1/register route
│   └── services/
│       ├── __init__.py
│       └── user_service.py     # Registration business logic & DB persistence
├── docs/
│   ├── api_examples.md         # Ready-to-use curl commands
│   ├── postman_collection.json # Postman-importable collection
│   └── User_Registration_API.pptx
├── tests/
│   ├── __init__.py
│   ├── conftest.py             # Isolated in-memory SQLite DB per test
│   └── test_register.py        # 32 pytest test cases
├── .env.example                # Placeholder environment variables
├── .gitignore
├── IMPLEMENTATION_NOTES.md
├── README.md
└── requirements.txt
```

---

## Setup & Running Locally

### 1. Create and activate a virtual environment
```bash
python -m venv .venv

# Windows (PowerShell)
.\.venv\Scripts\Activate.ps1

# macOS / Linux
source .venv/bin/activate
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Configure environment variables
```bash
# Windows (PowerShell)
Copy-Item .env.example .env

# macOS / Linux
cp .env.example .env
```
Edit `.env` if needed (never commit `.env` to Git).

### 4. Start the API server
```bash
uvicorn app.main:app --reload
```
- API Base URL: `http://127.0.0.1:8000`
- Interactive Swagger Docs: `http://127.0.0.1:8000/docs`

### 5. Run the test suite
```bash
pytest -v
```

---

## Endpoints

### `GET /health`
Returns service health status.
- **Response (`200 OK`)**:
```json
{"status":"ok"}
```

### `POST /api/v1/register`
Registers a new user account.

- **Request Body (`application/json`)**:
```json
{
  "full_name": "Alice Johnson",
  "email": "alice@example.com",
  "password": "S3cure!Pass"
}
```

- **Success Response (`201 Created`)**:
```json
{
  "id": "a3962032-e2a1-4f6b-9a12-994ab5bfa35d",
  "full_name": "Alice Johnson",
  "email": "alice@example.com",
  "created_at": "2026-12-11T05:36:45.632162"
}
```
> **Note:** `password` and `password_hash` are **never** returned or logged.

### Repeat-Request (Idempotency) Behaviour
`POST /api/v1/register` is **not** silently idempotent on duplicate submissions:
- **1st identical request:** Creates the user and returns **`201 Created`**.
- **2nd identical request:** Rejects the duplicate email and returns **`409 Conflict`** (`EMAIL_ALREADY_EXISTS`).

---

## Validation Rules

| Field | Rules |
| :--- | :--- |
| `full_name` | Required; leading/trailing whitespace trimmed; **2–100 characters** after trimming |
| `email` | Required; valid email format (`EmailStr`); trimmed; normalized to **lowercase**; **max 254 characters** |
| `password` | Required; **8–64 characters**; must contain at least **1 uppercase**, **1 lowercase**, **1 digit**, and **1 special character**; **no leading or trailing whitespace** |
| Extra fields | Any unknown/extra JSON fields are **rejected** (`422 VALIDATION_ERROR`) |

---

## Error Format & Error Codes

All error responses (`422`, `409`, `500`) share the same structured envelope:
```json
{
  "error": {
    "code": "ERROR_CODE",
    "message": "Human-readable summary",
    "details": [
      { "field": "field_name", "issue": "Description of the issue" }
    ]
  }
}
```

| HTTP Status | Error Code | When It Occurs |
| :--- | :--- | :--- |
| `422` | `VALIDATION_ERROR` | Missing/invalid fields, weak password, boundary violation, extra fields, or malformed JSON |
| `409` | `EMAIL_ALREADY_EXISTS` | Email is already registered (case-insensitive) or concurrent `IntegrityError` |
| `500` | `INTERNAL_ERROR` | Unexpected server error (returns generic message; never leaks stack traces) |

---

## Live `curl` Examples (with Real Outputs)

### 1. Success (`201 Created`)
```bash
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"Alice Johnson","email":"alice@example.com","password":"S3cure!Pass"}'
```
**Response:**
```http
HTTP/1.1 201 Created
content-type: application/json

{"id":"a3962032-e2a1-4f6b-9a12-994ab5bfa35d","full_name":"Alice Johnson","email":"alice@example.com","created_at":"2026-12-11T05:36:45.632162"}
```

### 2. Invalid Input (`422 Unprocessable Entity`)
```bash
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"A","email":"not-an-email","password":"weak","role":"admin"}'
```
**Response:**
```http
HTTP/1.1 422 Unprocessable Entity
content-type: application/json

{"error":{"code":"VALIDATION_ERROR","message":"Request validation failed.","details":[{"field":"full_name","issue":"String should have at least 2 characters"},{"field":"email","issue":"value is not a valid email address: An email address must have an @-sign."},{"field":"password","issue":"String should have at least 8 characters"},{"field":"role","issue":"Extra inputs are not permitted"}]}}
```

### 3. Duplicate Email — Case-Insensitive (`409 Conflict`)
```bash
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"Alice J","email":"ALICE@example.com","password":"An0ther!Pass"}'
```
**Response:**
```http
HTTP/1.1 409 Conflict
content-type: application/json

{"error":{"code":"EMAIL_ALREADY_EXISTS","message":"A user with this email address already exists.","details":[{"field":"email","issue":"An account with this email already exists."}]}}
```

### 4. Repeat Identical Request (`201` then `409`)
```bash
# First request
curl -s -i -X POST http://127.0.0.1:8000/api/v1/register \
  -H "Content-Type: application/json" \
  -d '{"full_name":"Bob Smith","email":"bob@example.com","password":"B0b!Secure9"}'
```
**First Response:**
```http
HTTP/1.1 201 Created
content-type: application/json

{"id":"271741fd-084f-40ed-b09d-05512b0ea0a5","full_name":"Bob Smith","email":"bob@example.com","created_at":"2026-12-11T05:36:45.754992"}
```
**Second Response (same payload):**
```http
HTTP/1.1 409 Conflict
content-type: application/json

{"error":{"code":"EMAIL_ALREADY_EXISTS","message":"A user with this email address already exists.","details":[{"field":"email","issue":"An account with this email already exists."}]}}
```
