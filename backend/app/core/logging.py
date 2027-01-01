"""Structured logging configuration with automatic sensitive field redaction."""

import logging
import re
from typing import Any

import structlog

SENSITIVE_KEYS = {
    "password",
    "current_password",
    "new_password",
    "vault_passphrase",
    "passphrase",
    "private_key",
    "encrypted_private_key",
    "aes_key",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "secret",
    "aws_secret_access_key",
}

BEARER_PATTERN = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)


def redact_sensitive_data(
    _logger: Any, _method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Structlog processor that redacts credentials, tokens, and cryptographic secrets."""
    sanitized: dict[str, Any] = {}
    for key, value in event_dict.items():
        if key.lower() in SENSITIVE_KEYS:
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, str):
            sanitized[key] = BEARER_PATTERN.sub("Bearer [REDACTED]", value)
        elif isinstance(value, dict):
            sanitized[key] = {
                k: "[REDACTED]" if k.lower() in SENSITIVE_KEYS else v
                for k, v in value.items()
            }
        else:
            sanitized[key] = value
    return sanitized


def configure_logging(debug: bool = False) -> None:
    """Initialize structured JSON/console logging with secret redaction."""
    log_level = logging.DEBUG if debug else logging.INFO
    logging.basicConfig(level=log_level, format="%(message)s")

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            redact_sensitive_data,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(log_level),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str = "zerovault") -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
