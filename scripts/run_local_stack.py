"""Run ZeroVault local non-Docker stack (Moto S3 on :9000 + FastAPI on :8000) for E2E & benchmarks."""

import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from moto.server import ThreadedMotoServer


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    backend_dir = root / "backend"
    db_path = backend_dir / "zerovault_e2e.db"
    checkpoint_path = backend_dir / "e2e_checkpoints.jsonl"

    for p in (db_path, checkpoint_path):
        if p.exists():
            p.unlink()

    s3_server = ThreadedMotoServer(ip_address="127.0.0.1", port=9000)
    s3_server.start()
    print("[ZeroVault] Local S3-compatible MotoServer listening on http://127.0.0.1:9000", flush=True)

    env = os.environ.copy()
    env.update(
        {
            "APP_ENV": "development",
            "DATABASE_URL": f"sqlite+aiosqlite:///{db_path.as_posix()}",
            "DATABASE_SYNC_URL": f"sqlite:///{db_path.as_posix()}",
            "STORAGE_BACKEND": "minio",
            "S3_BUCKET_NAME": "zerovault-encrypted-objects",
            "S3_ENDPOINT_URL": "http://127.0.0.1:9000",
            "S3_PUBLIC_ENDPOINT_URL": "http://127.0.0.1:9000",
            "AWS_ACCESS_KEY_ID": "zerovault_dev_key",
            "AWS_SECRET_ACCESS_KEY": "zerovault_dev_secret",
            "AUDIT_CHECKPOINT_FILE": str(checkpoint_path),
            "JWT_SECRET_KEY": "e2e-local-secret-key-at-least-64-chars-long-0000000000000000000",
            "BACKEND_CORS_ORIGINS": '["http://localhost:5173","http://127.0.0.1:5173"]',
            "RATE_LIMIT_ENABLED": "true",
            "AUTH_RATE_LIMIT_REQUESTS": "500",
            "API_RATE_LIMIT_REQUESTS": "5000",
            "REDIS_URL": "",
        }
    )

    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=backend_dir,
        env=env,
        check=True,
    )

    uvicorn_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=backend_dir,
        env=env,
    )

    def _shutdown(*_args: object) -> None:
        uvicorn_proc.terminate()
        s3_server.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while uvicorn_proc.poll() is None:
            time.sleep(0.5)
    finally:
        if uvicorn_proc.poll() is None:
            uvicorn_proc.terminate()
        s3_server.stop()


if __name__ == "__main__":
    main()
