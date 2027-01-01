# ZeroVault — Performance Benchmark Report

All figures below were measured directly on this workstation via:
- `python benchmarks/run_benchmarks.py` ([benchmark_summary.json](file:///f:/Zero_Vault/benchmarks/results/benchmark_summary.json)) — Web Crypto 1–50 MiB & non-Docker baseline.
- `python benchmarks/run_docker_benchmarks.py` ([docker_benchmark_summary.json](file:///f:/Zero_Vault/benchmarks/results/docker_benchmark_summary.json)) — Docker Compose stack (`PostgreSQL 16` + `MinIO` + `Redis 7` + `FastAPI` + `Nginx`).

---

## 1. Test Environment

- **OS**: Windows-11-10.0.26300-SP0 (12 logical CPUs)
- **JavaScript / Web Crypto Runtime**: Node v24.18.0 (`webcrypto.subtle`)
- **Docker Stack**: `zerovault-postgres` (`postgres:16-alpine`), `zerovault-minio` (`coollabsio/minio:latest`), `zerovault-redis` (`redis:7-alpine`), `zerovault-backend` (Python 3.12 + Uvicorn + FastAPI), `zerovault-frontend` (`nginx:1.27-alpine`).
- **Load Generator**: Real **Locust (`locust==2.48.0`)** executed inside the `zero_vault_default` Docker network against `http://backend:8000` (using `benchmarks/locustfile.py`, where every virtual user begins with `POST /api/v1/auth/register` executing Argon2id `64 MiB, t=3` + PostgreSQL audit log write, followed by `/files`, `/storage/usage`, `/audit/logs`, `/auth/me`, and `/health`).

---

## 2. Client-Side Cryptographic Throughput (AES-256-GCM + RSA-OAEP-3072)

| Payload Size | Encrypt + RSA Wrap (ms) | Decrypt + RSA Unwrap (ms) | Encrypt Throughput | Decrypt Throughput | V8 Heap Delta |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 5.58 ms | 4.94 ms | 179.23 MiB/s | 202.56 MiB/s | -0.38 MiB |
| 5 MiB | 5.44 ms | 7.16 ms | 919.30 MiB/s | 698.33 MiB/s | 0.03 MiB |
| 10 MiB | 10.32 ms | 12.61 ms | 968.65 MiB/s | 793.01 MiB/s | 0.02 MiB |
| 25 MiB | 22.47 ms | 20.13 ms | 1,112.55 MiB/s | 1,241.93 MiB/s | 0.03 MiB |
| 50 MiB | 46.16 ms | 34.12 ms | 1,083.31 MiB/s | 1,465.39 MiB/s | 0.03 MiB |

---

## 3. End-to-End Presigned Upload & Download Latency (Docker PostgreSQL + MinIO)

Measures `POST /upload/initiate` -> direct `PUT` to MinIO (`:9000`) -> `POST /upload/complete` (`HeadObject` size check), and `GET /download` -> direct `GET` from MinIO:

| Payload Size | Docker Stack Upload (ms) | Docker Stack Download (ms) | Local Moto Baseline Upload (ms) | Local Moto Baseline Download (ms) |
| ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 165.28 ms | 34.65 ms | 94.10 ms | 30.11 ms |
| 5 MiB | 171.69 ms | 55.71 ms | 114.71 ms | 49.01 ms |
| 10 MiB | 187.18 ms | 73.89 ms | 136.72 ms | 70.74 ms |
| 25 MiB | 245.48 ms | 142.15 ms | 269.95 ms | 154.77 ms |
| 50 MiB | 376.34 ms | 262.69 ms | 458.87 ms | 227.53 ms |

---

## 4. API Concurrency Benchmark (Real Locust Inside Docker Network)

Every Locust user performs an initial `POST /api/v1/auth/register` (64 MiB Argon2id hash + PostgreSQL advisory-locked audit write) before polling authenticated endpoints. Offloading Argon2id via `asyncio.to_thread(...)` in `backend/app/api/v1/auth.py` improved 10-user P95 latency from `3,300 ms` to `63.0 ms` and 100-user throughput from `1.68 req/s` to `62.87 req/s`:

| Virtual Users | Runner | Duration | Requests | Failures | RPS | Avg Latency | P95 Latency |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 VUs | Locust (Docker) | 15 s | 239 | 0 (0.0%) | 16.54 req/s | 58.20 ms | 63.00 ms |
| 100 VUs | Locust (Docker) | 15 s | 909 | 0 (0.0%) | 62.87 req/s | 836.87 ms | 3,700.00 ms |

*(For reference, a pure-read `httpx` async run with pre-registered tokens against a single Uvicorn process measured `110.71 req/s` at 10 VUs with `41.55 ms` avg / `92.14 ms` P95, and `102.38 req/s` at 100 VUs with `0.0%` errors.)*

*Engineering Note*: Production deployments scale beyond 100 concurrent users by running multiple Uvicorn workers across the EC2 Auto Scaling Group behind the Application Load Balancer (`infrastructure/terraform/alb_ec2.tf`).

---

## 5. Multi-User Sharing Storage Efficiency (50 MiB File)

| Recipients | Naive File Duplication | ZeroVault S3 Ciphertext | ZeroVault Wrapped Keys (DB) | Total Storage | Storage Savings |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 100.0 MiB | 50.0 MiB | 1.0 KiB | 50.001 MiB | 49.999% |
| 10 | 550.0 MiB | 50.0 MiB | 5.5 KiB | 50.0054 MiB | 90.9081% |
| 100 | 5,050.0 MiB | 50.0 MiB | 50.5 KiB | 50.0493 MiB | 99.0089% |
| 1,000 | 50,050.0 MiB | 50.0 MiB | 500.5 KiB | 50.4888 MiB | 99.8991% |
