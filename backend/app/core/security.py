"""Cryptographic and authentication helper utilities for the backend.

IMPORTANT ARCHITECTURAL NOTE:
The backend NEVER generates, receives, or stores plaintext file encryption keys
(AES keys), vault passphrases, or unencrypted RSA private keys.
Backend cryptography here is strictly limited to:
1. Argon2id password hashing for account authentication (distinct from client vault passphrase).
2. Short-lived JWT access token signing/verification.
3. Opaque refresh token generation and SHA-256 hashing for DB storage.
4. SHA-256 public key fingerprint computation and verification.
5. Deterministic SHA-256 hash chaining for tamper-evident audit logs.
"""

import base64
import hashlib
import hmac
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import get_settings

# OWASP-aligned Argon2id configuration for authentication password hashing
_password_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
)


def hash_password(password: str) -> str:
    """Hash a user account login password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext login password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """Check whether stored Argon2id parameters should be upgraded."""
    return _password_hasher.check_needs_rehash(password_hash)


def create_access_token(
    user_id: str,
    role: str,
    email: str,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a short-lived signed JWT access token."""
    settings = get_settings()
    now = datetime.now(UTC)
    expire = now + (expires_delta or timedelta(minutes=settings.access_token_expire_minutes))
    payload = {
        "sub": str(user_id),
        "role": role,
        "email": email,
        "type": "access",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token. Raises jwt.PyJWTError on failure."""
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=[settings.jwt_algorithm],
        options={"require": ["sub", "exp", "iat", "type"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Invalid token type")
    return payload


def generate_refresh_token() -> str:
    """Generate a cryptographically secure opaque refresh token."""
    return secrets.token_urlsafe(48)


def generate_csrf_token() -> str:
    """Generate a random CSRF double-submit token."""
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Compute SHA-256 hex digest of an opaque token for database storage."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_compare(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing side-channels."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def compute_public_key_fingerprint(spki_base64: str) -> str:
    """Compute SHA-256 hex fingerprint over decoded SPKI DER bytes.

    Accepts either raw Base64 SPKI or PEM-wrapped PUBLIC KEY.
    """
    cleaned = spki_base64.strip()
    if "-----BEGIN" in cleaned:
        lines = [line.strip() for line in cleaned.splitlines() if not line.startswith("-----")]
        cleaned = "".join(lines)
    raw_bytes = base64.b64decode(cleaned, validate=True)
    return hashlib.sha256(raw_bytes).hexdigest()


def compute_audit_hash(
    sequence_number: int,
    user_id: str | None,
    file_id: str | None,
    action: str,
    source: str,
    timestamp_iso: str,
    previous_hash: str,
    metadata: dict[str, Any],
) -> str:
    """Compute deterministic SHA-256 hash for an audit log entry.

    Uses sorted JSON keys and canonical formatting so independent verification
    reproduces the exact digest across Python and PostgreSQL queries.
    """
    canonical_payload = json.dumps(
        {
            "sequence_number": sequence_number,
            "user_id": user_id,
            "file_id": file_id,
            "action": action,
            "source": source,
            "timestamp": timestamp_iso,
            "previous_hash": previous_hash,
            "metadata": metadata,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
