# ZeroVault — Live Demo Walkthrough Guide

Follow this script when demonstrating ZeroVault in technical interviews:

1. **Landing & Architecture (`/`, `/architecture`)**:
   - Highlight the core thesis: *HTTPS protects data in transit, but ZeroVault protects data at rest against the cloud provider and backend server itself.*
2. **Registration & Client-Side Keygen (`/register` -> `/vault/create`)**:
   - Create **Alice** (`alice@example.com`) with an account login password.
   - Generate Alice's **3072-bit RSA-OAEP** keypair inside the browser, wrapped with a separate **Vault Passphrase** via **Argon2id (64 MiB, 3 iterations)**, and save the 256-bit Recovery Code.
   - Open DevTools Network tab to show that `PUT /api/v1/keys/backup` sends only `public_key` and `encrypted_private_key`—never the vault passphrase or plaintext private key.
3. **Encrypted Direct-to-S3 Upload (`/dashboard`)**:
   - Drag and drop a confidential file. Point out the **Encryption Transparency Panel** stepping through AES key generation, AES-256-GCM encryption, RSA key wrapping, and direct `PUT` to MinIO/S3 via presigned URL.
   - Inspect the MinIO/S3 object to show binary `[ZV1\0]...` ciphertext and random `vault/<user>/<uuid>` key.
4. **Zero-Knowledge Sharing & Fingerprint Pinning**:
   - Register **Bob** (`bob@example.com`) in an incognito window.
   - As Alice, click **Share**, look up Bob's email, inspect his **SHA-256 Public Key Fingerprint**, confirm local pinning, and grant read access.
   - Note that S3 ciphertext was **not duplicated**—only a 512-byte wrapped AES key row was created in PostgreSQL.
5. **Recipient Decryption & Access Revocation**:
   - As Bob, navigate to **Shared with Me** and click **Decrypt & Download**—original filename and contents match byte-for-byte.
   - As Alice, click **Revoke** and verify Bob can no longer download the file.
6. **Audit Integrity & Admin Zero-Knowledge Proof (`/audit`, `/admin`)**:
   - Show the SHA-256 hash chain verification banner (`Verify Hash Chain`) and Admin Console's server-side table proving administrators only see opaque object keys and Base64 ciphertext blobs.
