# ZeroVault — Zero-Knowledge Cloud Storage & Secure File Sharing Platform

**Your Files. Your Keys. Your Privacy.**

ZeroVault is a full-stack, security-focused cloud storage and confidential file-sharing platform where all file encryption, decryption, filename protection, and RSA key wrapping happen strictly inside the user's browser. Neither the FastAPI backend nor AWS S3 / MinIO possesses plaintext files, AES file encryption keys, vault passphrases, or unencrypted RSA private keys.

> **Disclaimer**: ZeroVault is an educational and portfolio engineering project built with standardized cryptographic libraries and OWASP guidance. It has not undergone an independent third-party cryptographic audit.

---

## Problem Statement & Solution

Standard cloud storage providers rely primarily on HTTPS (TLS in transit) and server-managed encryption at rest. If an attacker compromises the backend server, cloud bucket, or database—or if a rogue administrator inspects stored files—plaintext user data is exposed.

**ZeroVault solves this** using client-side **hybrid cryptography**:
- Each file receives an independently generated **256-bit AES-GCM** key and unique 96-bit nonces in the browser's **Web Crypto API**.
- File contents, filenames, and metadata are encrypted locally before upload (`ZV1` binary format).
- The AES key is wrapped using the owner's **3072-bit RSA-OAEP (SHA-256)** public key.
- Binary ciphertext uploads **directly** from the browser to private **AWS S3** (or local **MinIO**) via short-lived presigned URLs—keeping file payloads completely off the FastAPI application servers.
- Sharing a file unwraps the AES key locally and re-wraps it with the recipient's RSA public key (verified via SHA-256 fingerprint + local key pinning), storing a small wrapped-key row in PostgreSQL without duplicating S3 ciphertext.

---

## Key Features

- **Dual-Credential Separation**: Account login password (Argon2id on backend) is strictly separated from the client-only **Vault Passphrase** (Argon2id via WebAssembly `hash-wasm` + AES-256-GCM key backup) plus an optional 256-bit Emergency Recovery Code.
- **Session & Web Security**: Short-lived JWT access tokens kept strictly in React memory (never `localStorage`), `HttpOnly` refresh cookies with DB-backed rotation & reuse detection, double-submit CSRF protection, security headers, strict CSP, and Redis-backed rate limiting.
- **Full File Management**: Minimalist Notion & Google Drive-inspired workspace (light/dark themes, collapsible sidebar, list/grid views, breadcrumbs, right-click context menu), drag-and-drop multi-file upload (up to 50 MiB), Live Encryption Transparency Panel, folders, sorting, client-side search over decrypted filenames, favorites, recent files, Trash, restore, permanent purge, and storage quotas.
- **Secure Zero-Knowledge Sharing**: Email recipient lookup, SHA-256 fingerprint display, local key pinning with unexpected key-change blocking, optional access expiration, permission history, and instant revocation.
- **Tamper-Evident Audit Logging**: Append-only SHA-256 hash-chained audit trail with PostgreSQL advisory locking, chain integrity verification, and external checkpoint anchoring.
- **Admin Security Console**: RBAC-protected metrics, failed login counts, audit chain checks, and a Zero-Knowledge Demonstration view proving admins cannot decrypt files or filenames.

---

## Technology Stack

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS v4, React Router v7, TanStack Query v5, Lucide Icons, Web Crypto API, `hash-wasm` (Argon2id).
- **Backend**: Python 3.12, FastAPI, Uvicorn, SQLAlchemy 2.0 (async), Pydantic v2, Alembic, `argon2-cffi`, `PyJWT`, `boto3`, `redis`, `structlog`.
- **Data & Storage**: PostgreSQL 16 (AWS RDS in prod), Redis 7, MinIO (local dev) / AWS S3 (prod).
- **DevOps & Testing**: Docker, Docker Compose, Terraform (VPC, ALB, EC2 ASG, RDS, S3, IAM, CloudWatch), GitHub Actions CI/CD, `pytest`, `vitest`, Playwright (Chrome), Locust.

---

## System Architecture

```mermaid
flowchart LR
    Browser["Browser (React + Web Crypto + Argon2id WASM)"]
    ALB["HTTPS Application Load Balancer"]
    API["Stateless FastAPI Backend"]
    DB["PostgreSQL (Users, Encrypted Keys, Permissions, Audit Chain)"]
    Redis["Redis (Rate Limiting)"]
    S3["Private AWS S3 / MinIO (ZV1 Binary Ciphertext Only)"]

    Browser -->|"Auth, Metadata & Presign API (HTTPS)"| ALB
    ALB --> API
    API --> DB
    API --> Redis
    API -->|"SigV4 Presigned URLs & HeadObject"| S3
    Browser -->|"Direct Binary Ciphertext PUT/GET"| S3
```

---

## Screenshots (Captured from Live Application)

### Landing Page
![ZeroVault Landing Page](docs/screenshots/01_landing.png)

### Encrypted Upload & Live Transparency Panel
![ZeroVault Dashboard Upload](docs/screenshots/02_dashboard_uploaded.png)

### Sharing with SHA-256 Public Key Fingerprint Verification
![ZeroVault Share Modal](docs/screenshots/03_share_fingerprint.png)

### Shared with Me (Recipient View)
![ZeroVault Shared with Me](docs/screenshots/04_shared_with_me.png)

### Tamper-Evident SHA-256 Audit Logs
![ZeroVault Audit Logs](docs/screenshots/05_audit_logs.png)

---

## Project Structure

```text
ZeroVault/
├── backend/                  # FastAPI modular monolith, SQLAlchemy models, Alembic, pytest
├── frontend/                 # React + TypeScript + Vite SPA, Web Crypto engine, Vitest & E2E
├── infrastructure/terraform/ # Modular AWS VPC, S3, RDS, IAM, ALB, EC2 ASG, CloudWatch
├── benchmarks/               # Web Crypto 1-50 MiB, presigned transfer, and Locust load suite
├── docs/                     # Architecture, Crypto, DB, Threat Model, Performance, 42 Interview Q&As
├── scripts/                  # Local non-Docker runner and E2E automation scripts
├── .github/workflows/        # CI pipeline + manual-approval deploy workflow
├── docker-compose.yml        # Postgres, Redis, MinIO, FastAPI backend, Nginx frontend
└── .env.example              # Environment variable template (placeholders only)
```

---

## Quick Start

### Option 1: Docker Compose (Recommended Full Stack)

```bash
cp .env.example .env
# Edit .env and replace all CHANGE_ME values
docker compose up --build
```

Services:
- Frontend: `http://localhost:5173`
- Backend API & Swagger Docs: `http://localhost:8000/docs`
- MinIO Console: `http://localhost:9001` (S3 API on `:9000`)

### Option 2: Windows PowerShell Local Development (No Docker Required)

```powershell
# 1. Install backend dependencies & run migrations
cd backend
python -m pip install -r requirements.txt
python -m alembic upgrade head

# 2. Install frontend dependencies
cd ..\frontend
npm install

# 3. Start local S3-compatible server + FastAPI backend (Terminal 1)
cd ..
python scripts/run_local_stack.py

# 4. Start Vite frontend (Terminal 2)
cd frontend
npm run dev
```

*(Bootstrap an admin account locally with `python -m app.utils.create_admin --email admin@example.com --username admin --password <password>` inside `backend/`.)*

---

## Running Automated Tests & Benchmarks

- **Backend Integration Tests** (`pytest`):
  ```powershell
  cd backend
  python -m pytest -v
  ```
- **Frontend Crypto Unit Tests & Build**:
  ```powershell
  cd frontend
  npm run typecheck
  npm run lint
  npm test
  npm run build
  ```
- **Live Chrome End-to-End Test**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts/run_e2e.ps1
  ```
- **Performance Benchmarks**:
  ```powershell
  python benchmarks/run_benchmarks.py
  ```

---
## Author's Name
    Dhansheera sadak

## Measured Benchmark Highlights

Measured locally on Windows 11 (12 CPUs), Node v24.18.0 WebCrypto, and the live **Docker Compose stack (`PostgreSQL 16` + `MinIO` + `Redis 7` + `FastAPI`)**:
- **50 MiB AES-256-GCM + RSA-OAEP-3072**: **46.16 ms** encrypt+wrap (`1,083.31 MiB/s`) and **34.12 ms** decrypt+unwrap (`1,465.39 MiB/s`).
- **50 MiB Presigned Docker MinIO Transfer Pipeline**: **376.34 ms** upload total, **262.69 ms** download total.
- **Docker Locust Load Test (including Argon2id registration)**: `16.54 req/s` (`58.20 ms` avg, `63.0 ms` P95, `0%` errors) at 10 VUs; `62.87 req/s` (`909` requests, `0%` errors) at 100 VUs.
- **Sharing Storage Savings**: Sharing one 50 MiB file with 1,000 recipients uses **50.49 MiB** total vs **50,050 MiB** under naive duplication (**99.90% savings**).

See [docs/PERFORMANCE.md](docs/PERFORMANCE.md) for full details.

---

## Documentation & Interview Prep

- [System Architecture](docs/ARCHITECTURE.md)
- [System Design & Sequence Diagrams](docs/SYSTEM_DESIGN.md)
- [Cryptographic Specification](docs/CRYPTOGRAPHY.md)
- [Database Design & ER Diagram](docs/DATABASE_DESIGN.md)
- [API Documentation](docs/API_DOCUMENTATION.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Security & Audit Integrity](docs/SECURITY.md)
- [AWS Cloud Deployment & Terraform](docs/CLOUD_DEPLOYMENT.md)
- [Performance Report](docs/PERFORMANCE.md)
- [Known Limitations](docs/LIMITATIONS.md)
- [Live Demo Guide](docs/DEMO_GUIDE.md)
- [Interview Guide (42 Q&As + Code Walkthrough)](docs/INTERVIEW_GUIDE.md)
