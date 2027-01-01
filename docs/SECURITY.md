# ZeroVault — Security Controls & Audit Integrity

## 1. Defense-in-Depth Controls Implemented

- **Passwords**: Hashed with `argon2-cffi` (Argon2id, 64 MiB memory, 3 iterations, parallelism 1).
- **JWT Access Tokens**: Short-lived (15 min) HS256 JWTs stored strictly in React memory (`api.ts`), never written to `localStorage` or `sessionStorage`.
- **Refresh Token Rotation & Reuse Detection**: Opaque 48-byte CSPRNG refresh tokens stored as SHA-256 hashes in `refresh_sessions`, transmitted via `HttpOnly` cookies, rotated on every `/auth/refresh`, and protected by double-submit `X-CSRF-Token` headers. Replaying an already rotated token revokes the entire `family_id`.
- **Rate Limiting**: Distributed Redis counter (`INCR` + `EXPIRE`) with automatic in-memory sliding-window fallback for local dev/tests. Strict per-IP limits on `/auth/*`.
- **Object-Level Authorization**: Every file, folder, permission, and download endpoint verifies ownership or active non-revoked, non-expired `FileAccess` on the backend.
- **Security Headers & CSP**: API middleware enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`, and `HSTS` in production. Frontend Nginx serves strict `Content-Security-Policy` permitting only `'self'` and `'wasm-unsafe-eval'` (required for `hash-wasm` Argon2id).
- **Log Redaction**: `structlog` processor (`backend/app/core/logging.py`) automatically redacts passwords, vault passphrases, tokens, authorization headers, and private key fields.

---

## 2. Tamper-Evident Audit Log Verification

```mermaid
flowchart LR
    G["Genesis Hash (64 zeros)"] --> R1["Seq #1: USER_REGISTERED\nhash_1 = SHA256(seq=1, prev=00..0, ts, meta)"]
    R1 --> R2["Seq #2: FILE_UPLOADED\nhash_2 = SHA256(seq=2, prev=hash_1, ts, meta)"]
    R2 --> R3["Seq #3: FILE_SHARED\nhash_3 = SHA256(seq=3, prev=hash_2, ts, meta)"]
    R3 --> CP["External Checkpoint Sink\n(audit_checkpoints.jsonl / S3 Object Lock)"]
```

- **Server-Observed vs Client-Reported**: Events are tagged `source="server"` because the backend records authentication, presigned upload completion, download authorization, and sharing. The backend explicitly notes that it cannot verify whether local browser decryption succeeded.
- **External Checkpoint**: `POST /api/v1/audit/checkpoint` snapshots the head sequence and hash into both `audit_checkpoints` and an external append-only sink (`AUDIT_CHECKPOINT_FILE`) so full-chain rewrites or tail truncation are detected by `GET /api/v1/audit/verify`.
