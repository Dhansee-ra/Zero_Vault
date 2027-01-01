# ZeroVault — Software Engineering, Cloud & Security Interview Guide

This guide prepares you to explain every design decision, cryptographic choice, cloud tradeoff, and code module in **ZeroVault** with confidence.

---

## Part 1: 42 Technical Interview Questions & Answers

### Zero-Knowledge & Cryptography

**1. Why doesn't HTTPS alone provide zero-knowledge storage?**
HTTPS (TLS) encrypts data **in transit** between the browser and the server, protecting against network eavesdroppers and ISP tampering. Once traffic reaches the load balancer or FastAPI backend, TLS terminates and the server reads plaintext. In zero-knowledge storage, the browser encrypts files **before** sending them, so even the backend server and AWS S3 never possess plaintext data or decryption keys.

**2. What is the difference between symmetric and asymmetric encryption?**
Symmetric encryption (like AES-256-GCM) uses the **same secret key** to encrypt and decrypt, and is extremely fast (hundreds of MiB/s) for large files. Asymmetric encryption (like RSA-3072) uses a mathematically linked **public/private key pair**, enabling secure key sharing without a pre-shared secret, at the cost of much slower computation and strict payload size limits (~318 bytes for RSA-3072-OAEP-SHA256).

**3. Why does ZeroVault use Hybrid Encryption (AES + RSA) instead of RSA alone or AES alone?**
RSA cannot directly encrypt multi-megabyte files because OAEP padding limits input to `< modulus - 2*hashLen - 2` bytes (~318 bytes for 3072-bit RSA with SHA-256). AES alone solves bulk speed, but doesn't let User A securely send a key to User B without a shared secret. Hybrid encryption combines both: a fresh 256-bit AES key encrypts the file, and RSA-OAEP wraps only the 32-byte AES key for the owner and each recipient.

**4. Why AES-256-GCM instead of AES-CBC?**
AES-GCM is **Authenticated Encryption with Associated Data (AEAD)**. It provides both confidentiality and integrity/authenticity via a 128-bit authentication tag, preventing padding oracle attacks and chosen-ciphertext tampering without requiring a separate HMAC construction.

**5. Why is nonce uniqueness critical in AES-GCM?**
In GCM (Galois/Counter Mode), reusing the same `(key, nonce)` pair leaks the XOR of plaintexts and allows an attacker to forge authentication tags by recovering the GHASH authentication subkey. ZeroVault generates a fresh 96-bit CSPRNG nonce (`crypto.getRandomValues`) for every encryption operation—including separate nonces for file body, filename, and metadata—and never modifies a file in place under the same key/nonce.

**6. What is AAD (Additional Authenticated Data) and how does ZeroVault use it?**
AAD is authenticated by the AES-GCM tag without being encrypted. ZeroVault binds domain-separation strings (`"zerovault:ZV1:body"`, `"zerovault:ZV1:filename"`, `"zerovault:ZV1:metadata"`, `"zerovault:v1:private-key-backup"`) into AAD so ciphertext encrypted for one purpose cannot be replayed or swapped into another context.

**7. Why RSA-OAEP with 3072-bit keys and SHA-256 instead of PKCS#1 v1.5 or 2048-bit?**
RSA PKCS#1 v1.5 encryption is vulnerable to Bleichenbacher padding oracle attacks; OAEP (`SHA-256`) provides IND-CCA2 security. A 3072-bit modulus provides ~128 bits of symmetric-equivalent security strength, matching AES-256/SHA-256 long-term recommendations better than 2048-bit (~112-bit equivalent).

**8. How are RSA private keys generated and protected?**
`window.crypto.subtle.generateKey` generates the 3072-bit RSA-OAEP keypair inside browser memory. The PKCS#8 private key is encrypted locally with AES-256-GCM using a key derived via **Argon2id** (`64 MiB` memory, `3` iterations, `parallelism=1`, random 128-bit salt) from the user's **vault passphrase**. Only the encrypted backup and public key are stored on the server.

**9. Why Argon2id instead of SHA-256 or PBKDF2 for passwords and vault passphrases?**
Fast hashes like SHA-256 can be brute-forced at billions of guesses/sec on GPUs. Argon2id is memory-hard (resistant to GPUs/ASICs via 64 MiB RAM requirement per attempt) and hybrid (combines Argon2i side-channel resistance with Argon2d GPU resistance).

**10. Why separate the Account Login Password from the Vault Passphrase?**
If both used the same secret, an account password reset or server-side login compromise would expose the encryption key—or allow the backend to capture the vault key during login. Keeping them separate ensures that resetting an account login password never grants access to encrypted files.

**11. What happens if a user loses both their vault passphrase and their recovery code?**
Data is permanently unrecoverable. Because ZeroVault servers never possess plaintext keys or passphrases, there is no "backdoor recovery."

**12. How does the optional Recovery Key work?**
During vault creation, the browser can generate a 256-bit CSPRNG recovery code (`ZV-XXXX-...`), derive a separate Argon2id key from it, and upload a second AES-GCM-encrypted copy of the PKCS#8 private key (`recovery_keys` table).

---

### Secure Sharing & Key Verification

**13. How are files shared without duplicating encrypted files in S3?**
The owner unwraps the file's 256-bit AES key in their browser using their RSA private key, fetches the recipient's RSA public key, re-wraps the same AES key with the recipient's public key, and inserts a new row in PostgreSQL `file_access`. The ciphertext in S3 remains untouched (`O(1)` S3 storage regardless of recipient count).

**14. What is Public-Key Substitution (MITM) and how does ZeroVault mitigate it?**
A malicious server could swap Bob's public key for an attacker's key when Alice asks to share. ZeroVault displays Bob's **SHA-256 public-key fingerprint** for out-of-band verification and implements **local key pinning** (`localStorage` per user): if Bob's key fingerprint ever changes unexpectedly, automatic sharing is blocked with a security alert.

**15. What are the limitations of access revocation in zero-knowledge sharing?**
Revoking a permission sets `revoked_at` in PostgreSQL so the backend stops issuing presigned download URLs and wrapped keys to that user. However, if the recipient already downloaded and decrypted the file before revocation, no server can remotely delete bytes off their hard drive.

**16. Why does ZeroVault encrypt filenames and folder names client-side?**
Even if file contents are encrypted, filenames like `layoff_list_2026.xlsx` or `medical_diagnosis.pdf` leak sensitive information in a database breach. Encrypting filenames and metadata with AES-256-GCM hides them from database admins and attackers.

**17. Which metadata still remains visible to the backend?**
Ciphertext sizes, storage quota totals, ownership (`owner_id`), sharing relationships (`file_access`), folder tree IDs, and timestamps remain visible because the backend needs them to enforce quotas, authorization, and sorting/pagination.

---

### Authentication, Sessions & Web Security

**18. Why store JWT access tokens in React memory instead of `localStorage`?**
Any XSS vulnerability can read `localStorage` and exfiltrate tokens permanently. Keeping short-lived (15 min) JWTs strictly in JS memory limits exposure, while long-lived refresh tokens stay in `HttpOnly` cookies inaccessible to JavaScript.

**19. How does Refresh Token Rotation with Reuse Detection work?**
Every refresh token is stored as a SHA-256 hash linked to a `family_id`. Calling `/auth/refresh` revokes the used token and issues a fresh one in the same family. If a previously rotated token is replayed (indicating theft), the backend immediately revokes **every** session in that `family_id`.

**20. Why do cookie-authenticated endpoints require CSRF protection?**
Cookies are attached automatically by browsers on cross-site requests. ZeroVault pairs the `HttpOnly` refresh cookie with a `SameSite` policy and a double-submit `X-CSRF-Token` header verified in constant time (`hmac.compare_digest`).

**21. What is the difference between Authentication and Authorization?**
**Authentication** proves *who* you are (login password -> JWT). **Authorization** checks *what* you are allowed to access (object-level check verifying `owner_id == user.id` or active non-expired, non-revoked `file_access` row, and `role == "admin"` on `/admin/*`).

**22. How does ZeroVault prevent SQL injection, XSS, and leaked secrets in logs?**
SQLAlchemy ORM uses parameterized queries exclusively; React auto-escapes rendered text and Nginx enforces strict CSP; `structlog` runs a custom redaction processor stripping passwords, passphrases, tokens, and keys from logs.

---

### Cloud Storage, Backend & Scalability

**23. Why separate PostgreSQL and AWS S3 instead of storing files as BYTEA blobs in Postgres?**
Relational databases are optimized for transactional metadata, joins, and locks—not multi-megabyte binary blobs, which bloat WAL logs, backups, and connection pools. S3 provides cheap, durable object storage (`11 9s`) with native presigned URL offloading.

**24. What are Presigned URLs and why do direct S3 uploads improve scalability?**
A presigned URL is an HTTP URL signed with AWS SigV4 (using backend IAM credentials) granting temporary permission (`300s`) for one specific `PUT` or `GET` on one object key. Because the browser uploads ciphertext directly to S3, the FastAPI backend handles zero file payload bandwidth—100 concurrent 50 MiB uploads don't saturate FastAPI RAM or network.

**25. How does the backend verify a direct-to-S3 upload wasn't faked or oversized?**
Before signing the PUT URL, `initiate_upload` reserves quota and creates an `UploadSession`. After the browser uploads to S3, `complete_upload` calls S3 `HeadObject` to verify the ciphertext exists and its `ContentLength` exactly equals the declared `expected_size` (and `<= 50 MiB`).

**26. Why does MinIO need both `S3_ENDPOINT_URL` and `S3_PUBLIC_ENDPOINT_URL` in Docker?**
Inside Docker Compose, FastAPI reaches MinIO at `http://minio:9000`, but the user's browser runs on the host and cannot resolve `minio`. Signing presigned URLs with `S3_PUBLIC_ENDPOINT_URL=http://localhost:9000` ensures the SigV4 `Host` signature matches what the browser sends.

**27. Why start with a modular monolith rather than microservices?**
A modular monolith (separated `api/`, `services/`, `models/`, `schemas/`, `middleware/`) avoids distributed transactions, network hops, and operational overhead while keeping boundaries clean enough to extract services (e.g., audit or storage worker) later if needed.

**28. How does ZeroVault stay stateless for horizontal scaling behind an ALB?**
Access tokens are self-contained JWTs; refresh sessions live in PostgreSQL; files live in S3; and rate limiting uses shared Redis (`INCR` + `EXPIRE`) instead of per-worker RAM. Adding more EC2 instances behind the ALB requires no sticky sessions.

**29. Horizontal vs Vertical scaling — which fits ZeroVault?**
Vertical scaling upgrades a single server's CPU/RAM (useful for PostgreSQL up to a point, but hits hardware ceilings and downtime). Horizontal scaling adds more stateless FastAPI EC2 instances in an Auto Scaling Group behind an ALB for high availability and elastic throughput.

**30. How do least-privilege IAM permissions protect the S3 bucket?**
The EC2 IAM instance profile grants only `s3:PutObject`, `s3:GetObject`, `s3:DeleteObject` on `arn:aws:s3:::bucket/vault/*` and `s3:ListBucket` on the bucket—no `iam:*`, no wildcard `*` admin access, and no static AWS keys embedded in code or frontend bundles.

---

### Audit Logging, DevOps & Reliability

**31. How does tamper-evident SHA-256 hash chaining work?**
Each `audit_logs` row includes `sequence_number`, canonical fields, `previous_hash`, and `current_hash = SHA256(canonical_json)`. Modifying or deleting any row breaks the hash link for that row and every subsequent row.

**32. How do you prevent race conditions when concurrent requests append to the audit chain?**
On PostgreSQL, `append_audit_log` acquires a transaction-scoped advisory lock (`pg_advisory_xact_lock`), ensuring concurrent transactions serialize their `MAX(sequence_number)` read and insert until commit.

**33. Why isn't hash chaining alone "tamper-proof" or a blockchain?**
If an attacker gains full write access to PostgreSQL, they could rewrite the entire table and recompute every hash from sequence #1. To detect full-chain rewrites or tail truncation, ZeroVault periodically anchors the head hash to an **external checkpoint sink** (`audit_checkpoints.jsonl` / S3 Object Lock in prod).

**34. What is the difference between backend-observed and client-reported events?**
The backend reliably observes `USER_LOGIN` or `FILE_DOWNLOAD_AUTHORIZED` (presigned URL issued), but it **cannot** know whether the browser successfully decrypted the ciphertext locally—because decryption happens offline in Web Crypto.

**35. How do Docker and Terraform complement each other?**
Docker packages reproducible application containers (`backend`, `frontend`) so dev matches prod; Terraform declaratively provisions and versions the underlying AWS cloud infrastructure (VPC, security groups, ALB, EC2 ASG, RDS, S3, IAM, CloudWatch).

**36. Why use Alembic migrations instead of `Base.metadata.create_all()` in production?**
`create_all()` only creates missing tables and cannot safely alter columns, add indexes, or roll back schema changes on an existing production PostgreSQL database. Alembic tracks versioned, reversible schema migrations.

**37. How does CI/CD prevent insecure or broken code from reaching production?**
GitHub Actions automatically runs `ruff` linting, `pytest` integration tests, Alembic migration checks, TypeScript `tsc`, ESLint, Vitest crypto tests, Vite production build, `pip-audit`, Docker builds, and `terraform validate` on every push/PR, while gating `terraform apply` behind manual environment approval.

**38. Why enforce a 50 MiB limit initially, and how would you scale to 5 GiB files?**
Single-shot `AES-GCM` in `ArrayBuffer` holds the entire file in browser RAM. To support multi-gigabyte files safely, ZeroVault's `ZV1` version field allows introducing `ZV2-CHUNKED` (streaming 5 MiB encrypted chunks with per-chunk nonces and counter AADs) paired with S3 Multipart Presigned URLs.

**39. What happens during a PostgreSQL database breach vs an S3 breach?**
In an S3 breach, attackers get random UUID blobs of AES-256-GCM ciphertext. In a DB breach, attackers get emails, metadata, Argon2id password hashes, and Argon2id+AES-GCM encrypted private keys—making strong user vault passphrases critical.

**40. Why does ZeroVault use `random object keys` instead of filenames in S3?**
Storing `vault/<user_id>/<uuid>` ensures S3 bucket listings, CloudTrail logs, and storage operators never see original filenames.

**41. How does quota reservation prevent race conditions on concurrent uploads?**
`initiate_upload` locks the user's `storage_quotas` row and adds `expected_size` to `reserved_bytes` before issuing the presigned PUT URL, releasing expired sessions automatically if an upload is abandoned.

**42. How does the Admin Console prove zero-knowledge without exposing user secrets?**
Admins can inspect system totals, failed logins, audit verification status, and raw encrypted database rows (`object_key`, Base64 `encrypted_filename` prefixes)—demonstrating visibly that the server holds no plaintext filenames or decryption keys.

---

## Part 2: Beginner-Friendly Code Walkthrough

If you have intermediate Python/SQL and basic React experience, here is how to read the codebase in 15 minutes:
1. **Start at `backend/app/models/`**: Look at `user.py`, `storage.py`, and `audit.py`—these Python classes map directly to PostgreSQL tables.
2. **Read `backend/app/core/security.py`**: Only ~140 lines! Shows how passwords (Argon2id), JWTs, key fingerprints (SHA-256), and audit chain hashes are computed.
3. **Trace an Upload in `backend/app/api/v1/files.py`**: Read `initiate_upload` -> `complete_upload` -> `authorize_download`. Notice how the FastAPI server never touches the file's bytes—it only signs S3 URLs and verifies `HeadObject`.
4. **Read `frontend/src/crypto/fileCrypto.ts`**: See how `crypto.subtle.generateKey` creates an AES key, `crypto.subtle.encrypt` encrypts the file + filename + metadata, and `crypto.subtle.wrapKey` locks the AES key with RSA-OAEP.
5. **Read `frontend/src/contexts/VaultContext.tsx`**: Shows how the unlocked `privateKey` lives strictly inside React `useState` (browser RAM) and vanishes when you lock the vault or close the tab.
