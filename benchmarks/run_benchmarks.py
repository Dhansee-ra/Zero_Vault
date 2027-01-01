"""Orchestrates real local benchmarks (Crypto + Upload/Download + Locust API load) and writes report."""

import asyncio
import base64
import csv
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

import httpx
from moto.server import ThreadedMotoServer


async def measure_upload_download_pipeline(api_base: str) -> list[dict]:
    """Measure end-to-end API + direct S3 presigned PUT/GET transfer durations for 1..50 MiB."""
    results = []
    async with httpx.AsyncClient(timeout=60.0) as client:
        reg = await client.post(
            f"{api_base}/api/v1/auth/register",
            json={
                "username": f"transfer_bench_{int(time.time())}",
                "email": f"transfer_{int(time.time())}@example.com",
                "password": "BenchmarkPassword!2026",
            },
        )
        reg.raise_for_status()
        headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

        # Note: increase quota via direct DB? Default quota is 1 GiB, enough for 1+5+10+25+50 = 91 MiB!
        for mib in (1, 5, 10, 25, 50):
            payload = os.urandom(mib * 1024 * 1024)
            t0 = time.perf_counter()
            init_r = await client.post(
                f"{api_base}/api/v1/files/upload/initiate",
                json={
                    "encrypted_file_size": len(payload),
                    "encrypted_filename": base64.b64encode(b"bench-filename").decode(),
                    "filename_nonce": base64.b64encode(b"123456789012").decode(),
                    "encrypted_metadata": base64.b64encode(b"bench-meta").decode(),
                    "metadata_nonce": base64.b64encode(b"123456789012").decode(),
                    "encryption_nonce": base64.b64encode(b"123456789012").decode(),
                },
                headers=headers,
            )
            init_r.raise_for_status()
            init_data = init_r.json()

            put_r = await client.put(
                init_data["presigned_upload_url"],
                content=payload,
                headers={"Content-Type": "application/octet-stream"},
            )
            put_r.raise_for_status()

            comp_r = await client.post(
                f"{api_base}/api/v1/files/upload/complete",
                json={
                    "file_id": init_data["file_id"],
                    "upload_session_id": init_data["upload_session_id"],
                    "encrypted_aes_key": base64.b64encode(b"wrapped-key-" * 16).decode(),
                    "recipient_key_version": 1,
                },
                headers=headers,
            )
            comp_r.raise_for_status()
            t_up_ms = (time.perf_counter() - t0) * 1000.0

            t1 = time.perf_counter()
            dl_r = await client.get(
                f"{api_base}/api/v1/files/{init_data['file_id']}/download",
                headers=headers,
            )
            dl_r.raise_for_status()
            get_r = await client.get(dl_r.json()["presigned_download_url"])
            get_r.raise_for_status()
            assert len(get_r.content) == len(payload)
            t_dl_ms = (time.perf_counter() - t1) * 1000.0

            results.append(
                {
                    "size_mib": mib,
                    "upload_total_ms": round(t_up_ms, 2),
                    "download_total_ms": round(t_dl_ms, 2),
                }
            )
    return results


async def run_async_load_test(api_base: str, virtual_users: int, duration_seconds: float = 10.0) -> dict:
    """Concurrent httpx load generator fallback when gevent native extensions are blocked by OS policy."""
    latencies_ms: list[float] = []
    failures = 0
    total_requests = 0

    limits = httpx.Limits(max_connections=max(20, virtual_users), max_keepalive_connections=virtual_users)
    async with httpx.AsyncClient(timeout=15.0, limits=limits) as client:
        reg = await client.post(
            f"{api_base}/api/v1/auth/register",
            json={
                "username": f"load_{virtual_users}_{int(time.time())}",
                "email": f"load_{virtual_users}_{int(time.time())}@example.com",
                "password": "BenchmarkPassword!2026",
            },
        )
        reg.raise_for_status()
        headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
        endpoints = [
            ("/health", {}),
            ("/api/v1/files", headers),
            ("/api/v1/storage/usage", headers),
            ("/api/v1/audit/logs", headers),
        ]

        deadline = time.perf_counter() + duration_seconds
        start_all = time.perf_counter()

        async def worker(worker_id: int) -> None:
            nonlocal failures, total_requests
            idx = worker_id
            while time.perf_counter() < deadline:
                path, hdrs = endpoints[idx % len(endpoints)]
                idx += 1
                t0 = time.perf_counter()
                try:
                    r = await client.get(f"{api_base}{path}", headers=hdrs)
                    dt = (time.perf_counter() - t0) * 1000.0
                    total_requests += 1
                    if r.status_code >= 400:
                        failures += 1
                    else:
                        latencies_ms.append(dt)
                except Exception:
                    total_requests += 1
                    failures += 1
                await asyncio.sleep(0.05)

        await asyncio.gather(*(worker(i) for i in range(virtual_users)))
        elapsed = time.perf_counter() - start_all

    latencies_ms.sort()
    avg_ms = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0
    p95_idx = min(len(latencies_ms) - 1, int(len(latencies_ms) * 0.95)) if latencies_ms else 0
    p95_ms = latencies_ms[p95_idx] if latencies_ms else 0.0
    return {
        "virtual_users": virtual_users,
        "runner": "httpx-async-load-generator",
        "duration_s": round(elapsed, 2),
        "requests": total_requests,
        "failures": failures,
        "error_rate_pct": round((failures / total_requests) * 100.0, 2) if total_requests else 0.0,
        "rps": round(total_requests / elapsed, 2) if elapsed > 0 else 0.0,
        "avg_ms": round(avg_ms, 2),
        "p95_ms": round(p95_ms, 2),
    }


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    backend_dir = root / "backend"
    results_dir = root / "benchmarks" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    db_path = backend_dir / "zerovault_bench.db"
    cp_path = backend_dir / "bench_checkpoints.jsonl"
    for p in (db_path, cp_path):
        if p.exists():
            p.unlink()

    # 1. Run real Web Crypto 1..50 MiB benchmark
    print("[Bench] Running Web Crypto AES-256-GCM + RSA-OAEP-3072 benchmark...")
    crypto_proc = subprocess.run(
        ["node", str(root / "benchmarks" / "crypto_benchmark.mjs")],
        capture_output=True,
        text=True,
        check=True,
    )
    crypto_data = json.loads(crypto_proc.stdout)

    # 2. Start Moto S3 + FastAPI for live upload/download & Locust API tests
    s3_server = ThreadedMotoServer(ip_address="127.0.0.1", port=9000)
    s3_server.start()
    env = os.environ.copy()
    env.update(
        {
            "APP_ENV": "benchmark",
            "DATABASE_URL": f"sqlite+aiosqlite:///{db_path.as_posix()}",
            "DATABASE_SYNC_URL": f"sqlite:///{db_path.as_posix()}",
            "STORAGE_BACKEND": "minio",
            "S3_BUCKET_NAME": "zerovault-bench-objects",
            "S3_ENDPOINT_URL": "http://127.0.0.1:9000",
            "S3_PUBLIC_ENDPOINT_URL": "http://127.0.0.1:9000",
            "AWS_ACCESS_KEY_ID": "bench-key",
            "AWS_SECRET_ACCESS_KEY": "bench-secret",
            "AUDIT_CHECKPOINT_FILE": str(cp_path),
            "JWT_SECRET_KEY": "bench-secret-key-at-least-64-characters-long-0000000000000000000",
            "RATE_LIMIT_ENABLED": "false",
            "REDIS_URL": "",
        }
    )

    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=backend_dir,
        env=env,
        check=True,
    )

    api_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=backend_dir,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        for _ in range(30):
            try:
                r = httpx.get("http://127.0.0.1:8000/health", timeout=1.0)
                if r.status_code == 200:
                    break
            except Exception:
                time.sleep(0.5)

        print("[Bench] Measuring 1..50 MiB presigned upload/download pipeline...")
        transfer_results = asyncio.run(measure_upload_download_pipeline("http://127.0.0.1:8000"))

        locust_summaries = []
        for users in (10, 100):
            csv_prefix = results_dir / f"locust_{users}u"
            print(f"[Bench] Running API load test ({users} concurrent virtual users)...")
            locust_env = os.environ.copy()
            locust_env["PURE_PYTHON"] = "1"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "locust",
                    "-f",
                    str(root / "benchmarks" / "locustfile.py"),
                    "--headless",
                    "-u",
                    str(users),
                    "-r",
                    str(min(users, 25)),
                    "-t",
                    "10s",
                    "--host",
                    "http://127.0.0.1:8000",
                    "--csv",
                    str(csv_prefix),
                    "--only-summary",
                ],
                env=locust_env,
                capture_output=True,
                text=True,
            )
            stats_file = Path(f"{csv_prefix}_stats.csv")
            if proc.returncode == 0 and stats_file.exists():
                with stats_file.open("r", encoding="utf-8") as f:
                    rows = list(csv.DictReader(f))
                agg = next((row for row in rows if row.get("Name") == "Aggregated"), rows[-1])
                locust_summaries.append(
                    {
                        "virtual_users": users,
                        "runner": "locust",
                        "requests": int(agg["Request Count"]),
                        "failures": int(agg["Failure Count"]),
                        "rps": float(agg["Requests/s"]),
                        "avg_ms": float(agg["Average Response Time"]),
                        "p95_ms": float(agg["95%"]),
                    }
                )
            else:
                print(f"[Bench] Locust blocked/unavailable on this host; running httpx async load generator for {users} VUs...")
                locust_summaries.append(
                    asyncio.run(run_async_load_test("http://127.0.0.1:8000", users, 10.0))
                )

        from sharing_efficiency import calculate_sharing_efficiency

        sharing_rows = calculate_sharing_efficiency()

        report = {
            "environment": {
                "os": platform.platform(),
                "python": platform.python_version(),
                "node": crypto_data["runtime"],
                "cpu_count": os.cpu_count(),
                "database": "SQLite WAL (local non-Docker benchmark run)",
                "object_storage": "Moto S3 HTTP Server (local)",
            },
            "crypto_benchmarks": crypto_data["results"],
            "transfer_benchmarks": transfer_results,
            "locust_api_benchmarks": locust_summaries,
            "sharing_efficiency": sharing_rows,
        }

        (results_dir / "benchmark_summary.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        print("[Bench] Saved benchmark_summary.json")
    finally:
        api_proc.terminate()
        s3_server.stop()
        for p in (db_path, cp_path):
            if p.exists():
                p.unlink()


if __name__ == "__main__":
    main()
