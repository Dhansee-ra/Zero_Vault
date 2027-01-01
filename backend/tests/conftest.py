"""Pytest fixtures for ZeroVault backend integration tests."""

import base64
import os
import uuid
from collections.abc import AsyncGenerator
from pathlib import Path

import pytest
import pytest_asyncio
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from moto.server import ThreadedMotoServer
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.database.base import Base
from app.database.session import create_engine_from_url, get_db
from app.main import create_app
from app.middleware.rate_limit import rate_limiter
from app.services.storage_service import reset_storage_service


def generate_test_rsa_bundle() -> dict:
    """Generate a real 3072-bit RSA keypair and simulated client-encrypted private key bundle."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    spki_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64 = base64.b64encode(spki_der).decode("ascii")
    digest = hashes.Hash(hashes.SHA256())
    digest.update(spki_der)
    fingerprint = digest.finalize().hex()

    return {
        "public_key": spki_b64,
        "public_key_fingerprint": fingerprint,
        "encrypted_private_key": base64.b64encode(b"simulated-aes-gcm-encrypted-pkcs8-key-blob").decode("ascii"),
        "key_derivation_salt": base64.b64encode(b"0123456789abcdef").decode("ascii"),
        "key_derivation_parameters": {
            "algorithm": "argon2id",
            "memory_cost": 65536,
            "time_cost": 3,
            "parallelism": 1,
            "hash_length": 32,
        },
        "private_key_encryption_nonce": base64.b64encode(b"123456789012").decode("ascii"),
        "key_version": 1,
    }


@pytest.fixture(scope="session")
def s3_endpoint_url() -> str:
    """Use real MinIO endpoint when TEST_S3_ENDPOINT_URL is set, else local MotoServer."""
    external = os.environ.get("TEST_S3_ENDPOINT_URL")
    if external:
        yield external
        return
    server = ThreadedMotoServer(port=0)
    server.start()
    _, port = server.get_host_and_port()
    endpoint = f"http://127.0.0.1:{port}"
    yield endpoint
    server.stop()


@pytest_asyncio.fixture
async def test_env(tmp_path: Path, s3_endpoint_url: str, monkeypatch: pytest.MonkeyPatch):
    """Configure isolated test DB (PostgreSQL or SQLite) and object storage (MinIO or Moto)."""
    checkpoint_file = tmp_path / "checkpoints.jsonl"
    bucket = f"zv-test-{uuid.uuid4().hex[:10]}"

    ext_db_url = os.environ.get("TEST_DATABASE_URL")
    if ext_db_url:
        db_url = ext_db_url
        sync_url = ext_db_url.replace("postgresql+asyncpg://", "postgresql+psycopg://", 1)
    else:
        db_file = tmp_path / "test_zerovault.db"
        db_url = f"sqlite+aiosqlite:///{db_file.as_posix()}"
        sync_url = f"sqlite:///{db_file.as_posix()}"

    access_key = os.environ.get("TEST_AWS_ACCESS_KEY_ID", "test-access-key")
    secret_key = os.environ.get("TEST_AWS_SECRET_ACCESS_KEY", "test-secret-key")
    redis_url = os.environ.get("TEST_REDIS_URL", "")

    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("DATABASE_SYNC_URL", sync_url)
    monkeypatch.setenv("STORAGE_BACKEND", "minio")
    monkeypatch.setenv("S3_BUCKET_NAME", bucket)
    monkeypatch.setenv("S3_ENDPOINT_URL", s3_endpoint_url)
    monkeypatch.setenv("S3_PUBLIC_ENDPOINT_URL", s3_endpoint_url)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", access_key)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", secret_key)
    monkeypatch.setenv("AUDIT_CHECKPOINT_FILE", str(checkpoint_file))
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-secret-key-at-least-64-characters-long-0000000000000000")
    monkeypatch.setenv("DEFAULT_USER_QUOTA_BYTES", str(10 * 1024 * 1024))  # 10 MiB for quota tests
    monkeypatch.setenv("MAX_FILE_SIZE_BYTES", str(5 * 1024 * 1024))  # 5 MiB limit for fast tests
    monkeypatch.setenv("REDIS_URL", redis_url)
    monkeypatch.setenv("AUTH_RATE_LIMIT_REQUESTS", "100")

    get_settings.cache_clear()
    reset_storage_service()
    await rate_limiter.reset()

    engine = create_engine_from_url(db_url)
    async with engine.begin() as conn:
        if ext_db_url:
            await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    app = create_app()

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_factory() as session:
            try:
                yield session
            except Exception:
                await session.rollback()
                raise

    app.dependency_overrides[get_db] = override_get_db

    from app.services.storage_service import get_storage_service

    storage = get_storage_service()
    storage.ensure_bucket_and_cors()

    yield {
        "app": app,
        "session_factory": session_factory,
        "s3_endpoint": s3_endpoint_url,
        "bucket": bucket,
        "checkpoint_file": checkpoint_file,
    }

    if ext_db_url:
        try:
            listed = storage._internal_client.list_objects_v2(Bucket=bucket).get("Contents", [])
            for obj in listed:
                storage.delete_object(obj["Key"])
            storage._internal_client.delete_bucket(Bucket=bucket)
        except Exception:
            pass
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)

    await engine.dispose()
    get_settings.cache_clear()
    reset_storage_service()


@pytest_asyncio.fixture
async def client(test_env: dict) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=test_env["app"])
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac
