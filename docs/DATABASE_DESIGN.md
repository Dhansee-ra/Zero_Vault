# ZeroVault — Database Design

ZeroVault uses **PostgreSQL** via **SQLAlchemy 2.0 (async)** and **Alembic** migrations. The database stores identities, public keys, passphrase-encrypted private key backups, wrapped file encryption keys, permissions, folder trees, quotas, and the SHA-256 hash-chained audit trail. **It never stores plaintext files, plaintext AES keys, vault passphrases, or unencrypted private keys.**

---

## Entity-Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ USER_KEYS : owns
    USERS ||--o| RECOVERY_KEYS : has
    USERS ||--o| STORAGE_QUOTAS : has
    USERS ||--o{ REFRESH_SESSIONS : holds
    USERS ||--o{ FOLDERS : owns
    USERS ||--o{ FILES : owns
    USERS ||--o{ FILE_ACCESS : receives
    USERS ||--o{ FAVORITES : bookmarks
    USERS ||--o{ AUDIT_LOGS : triggers

    FOLDERS ||--o{ FOLDERS : parent_of
    FOLDERS ||--o{ FILES : contains

    FILES ||--o{ FILE_ACCESS : shared_via
    FILES ||--o| UPLOAD_SESSIONS : tracked_by
    FILES ||--o{ FAVORITES : starred_in
    FILES ||--o{ AUDIT_LOGS : referenced_by

    USERS {
        uuid id PK
        string username UK
        string email UK
        string password_hash
        string role
        boolean is_active
        datetime created_at
        datetime updated_at
    }

    USER_KEYS {
        uuid id PK
        uuid user_id FK
        text public_key
        string public_key_fingerprint
        text encrypted_private_key
        string key_derivation_salt
        jsonb key_derivation_parameters
        string private_key_encryption_nonce
        int key_version
        boolean is_active
    }

    FILES {
        uuid id PK
        uuid owner_id FK
        uuid folder_id FK
        text encrypted_filename
        string filename_nonce
        text encrypted_metadata
        string metadata_nonce
        string object_key UK
        bigint encrypted_file_size
        string encryption_nonce
        string encryption_version
        string upload_status
        datetime deleted_at
    }

    FILE_ACCESS {
        uuid id PK
        uuid file_id FK
        uuid recipient_id FK
        int recipient_key_version
        text encrypted_aes_key
        string permission
        uuid shared_by FK
        datetime expires_at
        datetime revoked_at
    }

    AUDIT_LOGS {
        uuid id PK
        bigint sequence_number UK
        uuid user_id FK
        uuid file_id FK
        string action
        string source
        datetime timestamp
        string previous_hash
        string current_hash UK
        jsonb metadata
    }
```

---

## Concurrency & Integrity Controls

- **Partial Unique Index on `file_access`**: `uq_file_access_active_pair` enforces uniqueness on `(file_id, recipient_id) WHERE revoked_at IS NULL`. This prevents duplicate active permissions while cleanly allowing re-sharing after an earlier permission was revoked.
- **Row-Level Quota Locking**: `initiate_upload` locks the user's `storage_quotas` row (`SELECT ... FOR UPDATE` on PostgreSQL) and reserves `expected_size` before signing a presigned PUT URL, preventing concurrent uploads from exceeding quota.
- **Audit Chain Advisory Lock**: `append_audit_log` acquires `pg_advisory_xact_lock(90017001)` on PostgreSQL so concurrent requests never produce conflicting `sequence_number` values or fork the hash chain.
