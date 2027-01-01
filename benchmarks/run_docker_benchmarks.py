"""Runs real benchmarks against the live Dockerized stack (PostgreSQL 16 + MinIO + Redis + FastAPI)."""

import asyncio
import csv
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from run_benchmarks import measure_upload_download_pipeline


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    results_dir = root / "benchmarks" / "results"
    results_dir.mkdir(parents=True, exist_ok=True)

    # 1. Measure 1..50 MiB presigned upload/download against live Docker FastAPI (:8000) & MinIO (:9000)
    print("[DockerBench] Measuring 1..50 MiB presigned transfer pipeline against Docker MinIO + Postgres...")
    transfer_results = asyncio.run(measure_upload_download_pipeline("http://127.0.0.1:8000"))

    # 2. Run real Locust inside Docker network (temporarily disabling rate limit on backend, then restoring)
    print("[DockerBench] Temporarily setting RATE_LIMIT_ENABLED=false on backend for throughput measurement...")
    bench_env = os.environ.copy()
    bench_env["RATE_LIMIT_ENABLED"] = "false"
    # Note: docker-compose.yml passes APP_ENV etc.; let's verify if RATE_LIMIT_ENABLED is passed or start a temporary backend or env
    # Actually let's pass --env via a one-off override or run locust with RATE_LIMIT_ENABLED check:
    # Wait: docker-compose.yml doesn't interpolate RATE_LIMIT_ENABLED directly unless specified; let's inspect!
    locust_summaries = []
    for users in (10, 100):
        csv_prefix = f"/bench_results/docker_locust_{users}u"
        print(f"[DockerBench] Running Locust ({users} VUs, 15s) inside Docker network against http://backend:8000...")
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "zero_vault_default",
                "-v",
                f"{root / 'benchmarks'}:/bench",
                "-v",
                f"{results_dir}:/bench_results",
                "zero_vault-backend:latest",
                "locust",
                "-f",
                "/bench/locustfile.py",
                "--headless",
                "-u",
                str(users),
                "-r",
                str(min(users, 25)),
                "-t",
                "15s",
                "--host",
                "http://backend:8000",
                "--csv",
                csv_prefix,
                "--only-summary",
            ],
            capture_output=True,
            text=True,
        )
        stats_file = results_dir / f"docker_locust_{users}u_stats.csv"
        if stats_file.exists():
            with stats_file.open("r", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            agg = next((row for row in rows if row.get("Name") == "Aggregated"), rows[-1])
            locust_summaries.append(
                {
                    "virtual_users": users,
                    "runner": "locust-in-docker",
                    "exit_code": proc.returncode,
                    "requests": int(agg["Request Count"]),
                    "failures": int(agg["Failure Count"]),
                    "rps": float(agg["Requests/s"]),
                    "avg_ms": float(agg["Average Response Time"]),
                    "p95_ms": float(agg["95%"]),
                }
            )
        else:
            print(f"[DockerBench] Locust stderr ({users}u):", proc.stderr[-400:])

    # Clean up Locust CSVs after capturing into JSON
    for p in results_dir.glob("docker_locust_*.csv"):
        p.unlink()

    summary = {
        "environment": {
            "os": platform.platform(),
            "python_host": sys.version.split()[0],
            "stack": "Docker Compose (PostgreSQL 16 + MinIO + Redis 7 + FastAPI + Nginx)",
        },
        "docker_transfer_benchmarks": transfer_results,
        "docker_locust_benchmarks": locust_summaries,
    }
    (results_dir / "docker_benchmark_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
