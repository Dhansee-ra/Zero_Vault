# ZeroVault — System Design & Data Flows

## 1. User Registration & Vault Creation Flow

```mermaid
sequenceDiagram
    participant U as User Browser
    participant API as FastAPI Backend
    participant DB as PostgreSQL

    U->>API: POST /api/v1/auth/register (username, email, loginPassword)
    API->>API: Hash loginPassword with Argon2id
    API->>DB: Insert User + StorageQuota + RefreshSession + AuditLog
    API-->>U: 201 Created (Access JWT in memory + HttpOnly Refresh & CSRF cookies)

    U->>U: Generate RSA-OAEP-3072 keypair in Web Crypto
    U->>U: Derive 256-bit wrapping key from Vault Passphrase via Argon2id (64 MiB, t=3)
    U->>U: Encrypt PKCS#8 private key with AES-256-GCM + AAD
    U->>API: PUT /api/v1/keys/backup (public_key, fingerprint, encrypted_private_key, salt, nonce)
    API->>DB: Verify fingerprint & store UserKey (+ optional RecoveryKey)
    API-->>U: 200 OK
```

---

## 2. File Encryption & Direct Upload Flow

```mermaid
sequenceDiagram
    participant U as User Browser
    participant API as FastAPI Backend
    participant S3 as AWS S3 / MinIO

    U->>U: Generate random 256-bit AES key + 3 unique 96-bit nonces
    U->>U: Encrypt file body -> [ZV1\0][AES-GCM ciphertext + tag]
    U->>U: Encrypt filename & JSON metadata separately with domain AAD
    U->>U: Wrap AES key using owner's RSA-OAEP-3072 public key
    U->>API: POST /api/v1/files/upload/initiate (encrypted_size, encrypted metadata)
    API->>API: Check 50 MiB limit + lock StorageQuota + reserve bytes
    API->>S3: Sign 5-minute presigned PUT URL (random vault/<uid>/<uuid> key)
    API-->>U: presigned_upload_url, file_id, upload_session_id
    U->>S3: PUT binary ciphertext directly to S3/MinIO
    U->>API: POST /api/v1/files/upload/complete (wrapped AES key)
    API->>S3: HeadObject (verify exact byte count matches expected_size)
    API->>API: Mark completed, move reserved -> used bytes, append AuditLog
    API-->>U: 200 OK (FileRecord)
```

---

## 3. File Download & Decryption Flow

```mermaid
sequenceDiagram
    participant U as User Browser
    participant API as FastAPI Backend
    participant S3 as AWS S3 / MinIO

    U->>API: GET /api/v1/files/{id}/download
    API->>API: Verify owner OR active non-revoked non-expired FileAccess
    API->>S3: Sign 5-minute presigned GET URL
    API->>API: Append FILE_DOWNLOAD_AUTHORIZED to AuditLog
    API-->>U: presigned_download_url, wrapped AES key, nonces
    U->>S3: GET binary ciphertext blob directly
    U->>U: Unwrap AES key using in-memory RSA private key
    U->>U: Decrypt & verify AES-256-GCM tag (fails if modified)
    U->>U: Decrypt original filename & trigger browser save
```

---

## 4. Secure Zero-Knowledge File Sharing Flow

```mermaid
sequenceDiagram
    participant A as Owner Browser (Alice)
    participant API as FastAPI Backend
    participant B as Recipient Browser (Bob)

    A->>API: GET /api/v1/users/lookup/public-key?email=bob@example.com
    API-->>A: Bob's SPKI public key, key_version, SHA-256 fingerprint
    A->>A: Check local key pin (block & warn if key changed unexpectedly!)
    A->>A: Unwrap file AES key with Alice's RSA private key
    A->>A: Re-wrap AES key with Bob's RSA-OAEP public key
    A->>API: POST /api/v1/files/{id}/share (Bob's wrapped AES key, expiry)
    API->>API: Store FileAccess row (S3 ciphertext untouched) + AuditLog
    B->>API: GET /api/v1/shared/with-me -> Download & unwrap with Bob's private key
```
