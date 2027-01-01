"""FastAPI application factory and health/readiness endpoints for ZeroVault."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.database.session import get_db
from app.middleware.security import SecurityHeadersMiddleware
from app.services.storage_service import get_storage_service

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize structured logging and verify object storage bucket on startup."""
    settings = get_settings()
    configure_logging(debug=settings.debug)
    try:
        storage = get_storage_service()
        storage.ensure_bucket_and_cors()
    except Exception as exc:
        logger.warning("startup_storage_check_deferred", error=str(exc))
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="ZeroVault API",
        version="1.0.0",
        description=(
            "Zero-Knowledge Cloud Storage & Secure File Sharing Platform API. "
            "All file encryption, decryption, and private key protection occurs client-side."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.backend_cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
    )

    register_exception_handlers(app)
    app.include_router(api_router, prefix=settings.api_v1_prefix)

    @app.get("/health", tags=["Health"])
    async def health_check() -> dict:
        return {"status": "ok", "service": settings.app_name}

    @app.get("/ready", tags=["Health"])
    async def readiness_check(db: AsyncSession = Depends(get_db)) -> JSONResponse:
        db_ok = False
        try:
            await db.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            db_ok = False

        storage_ok = get_storage_service().check_health()
        ready = db_ok and storage_ok
        return JSONResponse(
            status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "ready" if ready else "degraded",
                "database": "up" if db_ok else "down",
                "object_storage": "up" if storage_ok else "down",
            },
        )

    return app


app = create_app()
