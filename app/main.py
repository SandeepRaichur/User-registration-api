"""
app/main.py
-----------
Application entrypoint for the User Registration API.
Initializes the FastAPI app, creates database tables on startup, registers
custom error handlers, mounts the registration router, and exposes GET /health.
"""

from contextlib import asynccontextmanager
from fastapi import FastAPI

from app.config import settings
from app.database import Base, engine
from app.errors import register_exception_handlers
from app.routers.register import router as register_router
from app.schemas import HealthResponse


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Ensure database tables exist when the application starts."""
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="User Registration API",
    version="1.0.0",
    description=(
        "Standalone user registration prototype with Pydantic v2 validation, "
        "Argon2id password hashing, SQLite persistence, and structured error handling."
    ),
    lifespan=lifespan,
)

# Register standardized 422 / 409 / 500 error handlers
register_exception_handlers(app)

# Mount API v1 registration routes
app.include_router(register_router)


@app.get(
    "/health",
    response_model=HealthResponse,
    tags=["Health"],
    summary="Health check",
)
def health_check() -> HealthResponse:
    """Return service health status."""
    return HealthResponse(status="ok")
