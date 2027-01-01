# ZeroVault — Cryptographic Specification

## 1. Primitive Selection (No Custom Cryptography)

All cryptographic primitives use standardized, battle-tested implementations:
- **Browser APIs**: W3C **Web Crypto API** (`window.crypto.subtle` + `crypto.getRandomValues`) and **WebAssembly Argon2id** via `hash-wasm`.
- **Backend APIs**: `argon2-cffi` (Argon2id account password hashing), `PyJWT` (HS256 short-lived JWTs), and Python `hashlib`/`hmac`/`secrets`.

| Purpose | Algorithm | Key / Digest Size | Nonce / Salt | Where Executed |
| --- | --- | --- | --- | --- |
| Account Password Hashing | Argon2id (`m=64 MiB, t=3, p=1`) | 256-bit hash | 128-bit random salt | Backend (`argon2-cffi`) |
| Vault Passphrase Key Derivation | Argon2id (`m=64 MiB, t=3, p=1`) | 256-bit AES key | 128-bit random salt | Browser (`hash-wasm`) |
| Private Key Backup Encryption | AES-256-GCM | 256-bit key | 96-bit CSPRNG nonce | Browser (Web Crypto) |
| File & Metadata Encryption | AES-256-GCM (`ZV1`) | 256-bit per-file key | 3 independent 96-bit nonces | Browser (Web Crypto) |
| AES Key Wrapping (Owner & Share) | RSA-OAEP (SHA-256) | 3072-bit modulus | OAEP randomized padding | Browser (Web Crypto) |
| Public Key Fingerprints & Audit Chain | SHA-256 | 256-bit digest | N/A | Browser & Backend |

---

## 2. Encrypted File Format (`ZV1`) & Chunking Readiness

Binary object stored in S3/MinIO (zero Base64 inflation on file payloads):

```text
+-------------------+---------------------------------------------------+
| 4 bytes: "ZV1\x00" | AES-256-GCM(fileBytes, key, bodyNonce, AAD_BODY)  |
| Magic + Version   | Ciphertext + 16-byte Authentication Tag           |
+-------------------+---------------------------------------------------+
```

### Domain Separation via Additional Authenticated Data (AAD)
Even though the file body, filename, and metadata JSON share the file's unique 256-bit AES key, every encryption operation uses:
1. A freshly generated **96-bit CSPRNG nonce** (`crypto.getRandomValues(new Uint8Array(12))`) — a nonce is never reused with the same key.
2. Distinct domain-separated **AAD**:
   - File body: `"zerovault:ZV1:body"`
   - Filename: `"zerovault:ZV1:filename"`
   - Metadata JSON: `"zerovault:ZV1:metadata"`
   - Folder name: `"zerovault:ZV1:folder"`
   - Private key backup: `"zerovault:v1:private-key-backup"`
   - Recovery key backup: `"zerovault:v1:recovery-key-backup"`

### Future `ZV2-CHUNKED` Design (>50 MiB Files)
Because `encryption_version` is persisted in `files.encryption_version` and prefixed in the binary header (`ZV1\x00`), adding large-file streaming multipart uploads later (`ZV2`) requires zero breaking changes: each 5 MiB chunk `i` can be encrypted with `AES-256-GCM(chunk_i, fileKey, deriveChunkNonce(baseNonce, i), AAD="zerovault:ZV2:chunk:" + i + ":final=" + isLast)` to prevent chunk reordering or truncation attacks.

---

## 3. Why Account Password and Vault Passphrase Are Separate

- **Account Password**: Sent over HTTPS during login so the server can verify identity against an Argon2id hash. If an admin resets your login password or an attacker compromises the backend's password-reset flow, they **cannot** derive your vault key.
- **Vault Passphrase**: Never leaves the browser. Only used locally inside Argon2id to decrypt your RSA private key backup. Losing both your vault passphrase and your optional 256-bit recovery code causes permanent inability to decrypt stored files.
