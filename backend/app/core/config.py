"""Core configuration module for ZeroVault.

All secrets and environment-specific settings are loaded from environment
variables or a local .env file using Pydantic Settings. No production secrets
are ever hardcoded.
"""

from functools import lru_cache

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application
    app_name: str = "ZeroVault"
    app_env: str = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    frontend_url: str = "http://localhost:5173"
    backend_cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:3000"]
    )
    trusted_hosts: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1", "testserver"])

    # Security & JWT
    jwt_secret_key: str = "dev-only-ephemeral-secret-change-in-production-min-64-chars-00000000"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    cookie_secure: bool = False
    cookie_samesite: str = "lax"
    cookie_domain: str = ""
    refresh_cookie_name: str = "zv_refresh_token"
    csrf_cookie_name: str = "zv_csrf_token"

    # Database
    database_url: str = "sqlite+aiosqlite:///./zerovault_dev.db"
    database_sync_url: str = "sqlite:///./zerovault_dev.db"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # Redis & Rate Limiting
    redis_url: str = ""
    rate_limit_enabled: bool = True
    auth_rate_limit_requests: int = 15
    auth_rate_limit_window_seconds: int = 60
    api_rate_limit_requests: int = 300
    api_rate_limit_window_seconds: int = 60

    # Object Storage (MinIO / AWS S3)
    storage_backend: str = "minio"  # "minio" or "s3"
    s3_bucket_name: str = "zerovault-encrypted-objects"
    s3_region: str = "us-east-1"
    s3_endpoint_url: str = "http://localhost:9000"
    s3_public_endpoint_url: str = "http://localhost:9000"
    aws_access_key_id: str = ""
    aws_secret_access_key: str = ""
    presigned_url_expire_seconds: int = 300
    max_file_size_bytes: int = 50 * 1024 * 1024  # 50 MiB
    default_user_quota_bytes: int = 1024 * 1024 * 1024  # 1 GiB
    upload_session_expire_seconds: int = 900  # 15 minutes

    # Audit Checkpoints
    audit_checkpoint_file: str = "./audit_checkpoints.jsonl"

    @field_validator("backend_cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: object) -> list[str]:
        if isinstance(v, str):
            v = v.strip()
            if v.startswith("["):
                import json

                return json.loads(v)
            return [item.strip() for item in v.split(",") if item.strip()]
        return list(v) if isinstance(v, (list, tuple)) else ["http://localhost:5173"]

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
