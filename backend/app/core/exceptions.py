"""Centralized exception types and HTTP error response handlers."""

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


class ZeroVaultError(Exception):
    """Base application exception with HTTP status code and machine-readable code."""

    def __init__(
        self,
        message: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        error_code: str = "bad_request",
    ) -> None:
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        super().__init__(message)


class AuthenticationError(ZeroVaultError):
    def __init__(self, message: str = "Invalid authentication credentials") -> None:
        super().__init__(message, status.HTTP_401_UNAUTHORIZED, "authentication_failed")


class AuthorizationError(ZeroVaultError):
    def __init__(self, message: str = "You do not have permission to perform this action") -> None:
        super().__init__(message, status.HTTP_403_FORBIDDEN, "forbidden")


class NotFoundError(ZeroVaultError):
    def __init__(self, message: str = "Requested resource was not found") -> None:
        super().__init__(message, status.HTTP_404_NOT_FOUND, "not_found")


class ConflictError(ZeroVaultError):
    def __init__(self, message: str = "Resource conflict") -> None:
        super().__init__(message, status.HTTP_409_CONFLICT, "conflict")


class QuotaExceededError(ZeroVaultError):
    def __init__(self, message: str = "Storage quota exceeded") -> None:
        super().__init__(message, status.HTTP_413_CONTENT_TOO_LARGE, "quota_exceeded")


class RateLimitError(ZeroVaultError):
    def __init__(self, message: str = "Too many requests, please try again later") -> None:
        super().__init__(message, status.HTTP_429_TOO_MANY_REQUESTS, "rate_limited")


class StorageServiceError(ZeroVaultError):
    def __init__(self, message: str = "Object storage operation failed") -> None:
        super().__init__(message, status.HTTP_502_BAD_GATEWAY, "storage_error")


def register_exception_handlers(app: FastAPI) -> None:
    """Attach consistent JSON exception handlers to the FastAPI application."""

    @app.exception_handler(ZeroVaultError)
    async def handle_zerovault_error(_: Request, exc: ZeroVaultError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "success": False,
                "error": {
                    "code": exc.error_code,
                    "message": exc.message,
                },
            },
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(_: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "success": False,
                "error": {
                    "code": "http_error",
                    "message": str(exc.detail),
                },
            },
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Sanitize validation errors so sensitive input values are never echoed back
        sanitized_errors = [
            {
                "loc": err.get("loc"),
                "msg": err.get("msg"),
                "type": err.get("type"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "success": False,
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed",
                    "details": sanitized_errors,
                },
            },
        )
