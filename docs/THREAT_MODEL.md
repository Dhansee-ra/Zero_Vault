# ZeroVault — Threat Model & Security Limitations

ZeroVault is designed with defense-in-depth and strict cryptographic separation, **but zero-knowledge web applications carry well-defined security boundaries**. This document states honestly what ZeroVault defends against and where browser-based architectures remain exposed.

---

## 1. Threat Matrix

| Threat Scenario | Mitigation in ZeroVault | Residual Risk / Honest Limitation |
| --- | --- | --- |
| **S3 / MinIO Bucket Breach** | Only binary AES-256-GCM ciphertext (`ZV1`) with random UUID object keys is stored. | Attackers observe object sizes and creation timestamps, but cannot decrypt contents or filenames. |
| **PostgreSQL Database Breach** | Passwords hashed with Argon2id; private keys encrypted locally with Argon2id + AES-256-GCM; refresh tokens SHA-256 hashed. | Metadata (emails, sharing graph, file sizes, timestamps) is exposed; weak user vault passphrases could be brute-forced offline if the attacker steals `encrypted_private_key`. |
| **Malicious Backend / Rogue Admin** | Server never receives plaintext AES keys, vault passphrases, or unencrypted private keys. Admin console proves server sees only ciphertext metadata. | **Critical Browser Limitation**: If the server operator serves malicious JavaScript to the user's browser, that script could steal keys when the user unlocks the vault. |
| **Public-Key Substitution (MITM)** | SHA-256 public key fingerprints displayed on share; local key pinning blocks automatic sharing if a previously pinned key changes unexpectedly. | First-contact key verification (`TOFU`) still requires out-of-band fingerprint comparison between sender and recipient. |
| **Ciphertext Tampering in Storage** | AES-256-GCM verifies the 128-bit authentication tag before returning any plaintext. | Tampering is reliably detected and blocked, though availability loss (deletion of S3 objects) requires S3 versioning/backups. |
| **Audit Log Tampering** | SHA-256 hash chaining + `pg_advisory_xact_lock` + external checkpoint sink (`audit_checkpoints.jsonl`). | Hash chaining is **tamper-evident**, not tamper-proof: an attacker who compromises BOTH PostgreSQL and the external checkpoint destination can rewrite both. |
| **Post-Share Access Revocation** | Revoking sets `revoked_at`, immediately denying future `/download` presigned URLs and wrapped keys. | **Revocation cannot erase files or keys** that a recipient already downloaded and decrypted before revocation. |
| **XSS / Token Theft** | JWT access tokens live strictly in React memory (never `localStorage`); refresh tokens use `HttpOnly`, `SameSite`, `Secure` cookies with CSRF double-submit; Nginx sets strict CSP. | Any XSS vulnerability executing in the page origin while the vault is unlocked could access in-memory `CryptoKey` objects. |
| **Compromised Client Endpoint** | N/A (out of scope of server/protocol). | OS malware, keyloggers, or malicious browser extensions can capture passphrases and plaintext before encryption. |
| **Encrypted-File Malware Scanning** | End-to-end encryption intentionally blinds the server to file contents. | The server cannot run antivirus/DLP scans on encrypted payloads; recipients must scan downloaded files locally. |

---

## 2. Certification Disclaimer

ZeroVault is a portfolio engineering project built using established cryptographic libraries and OWASP security practices. **It has not undergone an independent third-party cryptographic audit and is not certified for regulated compliance regimes (e.g., HIPAA, FedRAMP, SOC 2) without further hardening and external review.**
