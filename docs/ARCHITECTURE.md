# ZeroVault — System Architecture

## 1. Overview

ZeroVault is a modular monolithic zero-knowledge encrypted cloud storage and secure file-sharing platform. Its primary invariant is that **all plaintext files, plaintext filenames, folder names, AES file encryption keys, vault passphrases, and unencrypted RSA private keys stay strictly inside the user's browser**.

---

## 2. High-Level System Architecture

```mermaid
flowchart LR
    Browser["Browser SPA (React + Web Crypto + Argon2id WASM)"]
    ALB["HTTPS Application Load Balancer"]
    API["Stateless FastAPI Backend (Uvicorn)"]
    DB["PostgreSQL (Users, Keys, Access, Audit Chain)"]
    Redis["Redis (Distributed Rate Limiting)"]
    S3["Private AWS S3 / Local MinIO (Ciphertext Blobs Only)"]

    Browser -->|"1. Auth, Metadata, Presign Request (HTTPS)"| ALB
    ALB --> API
    API --> DB
    API --> Redis
    API -->|"2. Sign Presigned PUT/GET & Head Object"| S3
    Browser -->|"3. Direct Binary Ciphertext PUT/GET (Presigned URL)"| S3
```

---

## 3. Why This Architecture Scales

1. **Direct Browser-to-S3 Ciphertext Transfers**: Encrypted files up to 50 MiB travel directly between the browser and AWS S3 (or MinIO locally) over short-lived presigned URLs. FastAPI never buffers file bytes in memory or proxies file streams.
2. **Stateless Backend Instances**: JWT access tokens are verified statelessly via signature; refresh tokens are stored in PostgreSQL; rate limiting uses shared Redis state so multiple EC2 FastAPI instances scale horizontally behind an Application Load Balancer.
3. **Zero-Duplication Sharing**: Sharing a file with $N$ users stores $N$ small RSA-OAEP-wrapped AES key rows in PostgreSQL (`file_access`) while keeping a single encrypted ciphertext object in S3.

---

## 4. Source Code Layout (Beginner-Friendly Guide)

- `backend/app/main.py`: Creates the FastAPI application, attaches security headers and CORS, and exposes `/health` and `/ready`.
- `backend/app/core/security.py`: Handles Argon2id login password hashing, JWT creation/validation, opaque refresh token hashing, SHA-256 public key fingerprinting, and audit log hash chaining. (Never handles AES file keys or RSA private keys.)
- `backend/app/models/`: SQLAlchemy ORM table definitions (`User`, `UserKey`, `RecoveryKey`, `Folder`, `FileRecord`, `FileAccess`, `UploadSession`, `Favorite`, `StorageQuota`, `RefreshSession`, `AuditLog`, `AuditCheckpoint`).
- `backend/app/services/storage_service.py`: `boto3` S3/MinIO wrapper with separate internal (`s3_endpoint_url`) and browser-facing (`s3_public_endpoint_url`) clients so presigned URLs work both in Docker and production AWS.
- `backend/app/services/audit_service.py`: Appends tamper-evident SHA-256 hash-chained records with database locking (`pg_advisory_xact_lock` on PostgreSQL) and verifies the full chain against external checkpoints.
- `frontend/src/crypto/`: Browser-only cryptography powered by Web Crypto API (`AES-256-GCM`, `RSA-OAEP-3072`, `SHA-256`) and `hash-wasm` (`Argon2id`).
- `frontend/src/contexts/VaultContext.tsx`: Holds unlocked RSA keys strictly in React memory, manages local key pinning, and locks the vault on sign-out or manual lock.
