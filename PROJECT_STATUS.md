# ZeroVault — Project Status & Engineering Log

Last Updated: 2026-12-15

## Current Phase
Dockerized Full-Stack Validation Complete — **ALL SERVICES HEALTHY & VERIFIED**.

## Running Docker Stack (`docker compose ps`)
- `zerovault-frontend` (`nginx:1.27-alpine`) -> `http://localhost:5173`
- `zerovault-backend` (FastAPI + Uvicorn + Alembic) -> `http://localhost:8000` (`/docs`, `/health`, `/ready`)
- `zerovault-postgres` (`postgres:16-alpine`) -> Healthy (internal `postgres:5432`, host `127.0.0.1:5433` via `.env`)
- `zerovault-minio` (`coollabsio/minio:latest`) -> Healthy (`:9000` S3 API, `:9001` Console)
- `zerovault-redis` (`redis:7-alpine`) -> Healthy (`:6379`)

## Issues Discovered & Resolved During Docker Validation
1. **MinIO Docker Hub Repository Removal**: `minio/minio` community tags were removed from Docker Hub (`pull access denied`), resolved by switching `docker-compose.yml` to `coollabsio/minio:latest` and setting `MINIO_API_CORS_ALLOW_ORIGIN` so browser presigned PUT/GET requests succeed even though MinIO returns `NotImplemented` on S3 `PutBucketCors`.
2. **Backend Dependency Pins**: Updated `backend/requirements.txt` (`email-validator==2.4.0`, `moto[server]==5.2.7`, `ruff==0.17.7`, `locust==2.48.0`) to match PyPI distributions.
3. **MinIO Strict Signed `Content-Length` Enforcement**: Real MinIO enforces the signed `ContentLength` header on presigned PUTs at the storage layer (preventing mismatched uploads before `HeadObject`), whereas Moto accepted the PUT and failed at `complete_upload`; updated `test_files_and_sharing.py` to accept both `(400, 502)`.
4. **Redis Rate-Limiter Test Event-Loop Cleanup**: Updated `RateLimiterBackend.reset()` to close and clear the cached Redis client between `pytest-asyncio` loops.
5. **TanStack Query Cache Staleness on Revocation**: Set `staleTime: 0` and `refetchOnMount: "always"` in `frontend/src/App.tsx` so navigating back to `/shared/with-me` immediately reflects revoked shares.
6. **Async Event-Loop Argon2id Offload**: Wrapped `hash_password` and `verify_password` in `asyncio.to_thread(...)` inside `backend/app/api/v1/auth.py`, increasing 100-VU Docker Locust throughput from `1.68 req/s` to `62.87 req/s` and cutting 10-VU P95 latency from `3,300 ms` to `63.0 ms`.

## Verification Summary (Observed on Docker Stack)
- **Alembic PostgreSQL Migration**: Applied `f4a13a03fed7` (`PostgresqlImpl`) cleanly on `zerovault-postgres`.
- **Backend `ruff check app tests`**: All checks passed (`0` errors).
- **Backend `pytest -v` (against Docker PostgreSQL 16 + MinIO + Redis)**: **8/8 passed** in `18.64s` (including concurrent `pg_advisory_xact_lock` audit writes & tamper detection).
- **Chrome Playwright E2E against Dockerized Stack**: Passed (`run_e2e.mjs` + `verify_persistence.mjs` across `docker compose restart postgres minio redis backend frontend`, confirming `ZV1` ciphertext-only storage in MinIO and intact data/audit chain after restart).
- **Docker Benchmarks (`benchmarks/run_docker_benchmarks.py`)**: 50 MiB presigned MinIO upload `376.34 ms` / download `262.69 ms`; Locust 10 VUs `16.54 req/s` (`63 ms` P95, `0%` errors) and 100 VUs `62.87 req/s` (`0%` errors).

## Remaining Limitations / Notes
- **Terraform CLI** is not installed on this workstation (`do not install Terraform at this stage` respected), so `terraform validate` remains configured for CI ([ci.yml](file:///f:/Zero_Vault/.github/workflows/ci.yml)).
- **Browser Remote Debugging**: The `chrome_devtools` MCP subagent could not attach to a visible desktop Chrome window because Chrome remote debugging (`DevToolsActivePort`) was not enabled; headless Chrome verification ran end-to-end against `http://localhost:5173`.
- **Production vs Dev Settings**: Docker Compose uses `http://localhost` with `COOKIE_SECURE=false` for local testing; production AWS requires HTTPS via ALB/ACM (`COOKIE_SECURE=true`) as defined in `infrastructure/terraform/`.
