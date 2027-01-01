# ZeroVault — REST API Documentation

Interactive OpenAPI / Swagger UI is automatically served by FastAPI at:
- Swagger UI: `http://localhost:8000/docs`
- ReDoc: `http://localhost:8000/redoc`
- OpenAPI JSON: `http://localhost:8000/openapi.json`

All `/api/v1/*` endpoints return consistent JSON envelopes and enforce centralized exception handling (`400`, `401`, `403`, `404`, `409`, `413`, `422`, `429`).

---

## 1. Authentication & Profile (`/api/v1/auth`)

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/auth/register` | Public (Rate-limited) | Register account (Argon2id), optionally store initial vault keys, issue JWT + `HttpOnly` refresh cookie + CSRF cookie. |
| `POST` | `/auth/login` | Public (Rate-limited) | Authenticate with Argon2id password, issue JWT + rotated refresh/CSRF cookies. Logs `AUTH_LOGIN_FAILED` on invalid attempts. |
| `POST` | `/auth/refresh` | Cookie + `X-CSRF-Token` | Rotate refresh token and detect token reuse attacks (revokes whole token family on replay). |
| `POST` | `/auth/logout` | Cookie + `X-CSRF-Token` | Revoke active refresh session and clear cookies. |
| `GET` | `/auth/me` | Bearer JWT | Return current user profile and vault initialization flags. |
| `PATCH` | `/auth/me` | Bearer JWT | Update username. |
| `POST` | `/auth/change-password` | Bearer JWT | Update account login password & revoke sessions (does not alter vault passphrase or encrypted keys). |

## 2. Key Management

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/users/lookup/public-key?email=...` | Bearer JWT | Look up recipient's active RSA SPKI public key, `key_version`, and SHA-256 fingerprint. |
| `GET` | `/users/{id}/public-key` | Bearer JWT | Look up active public key by user UUID. |
| `GET` | `/keys/backup` | Bearer JWT | Retrieve caller's encrypted private-key backup, Argon2id salt/params, and optional recovery backup. |
| `PUT` | `/keys/backup` | Bearer JWT | Store or rotate encrypted private-key backup and recovery backup. |

## 3. Encrypted Files (`/api/v1/files`)

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/files/upload/initiate` | Bearer JWT | Validate 50 MiB limit, reserve quota, create pending file + upload session, return 5-min presigned S3 PUT URL. |
| `POST` | `/files/upload/complete` | Bearer JWT | Verify S3 `HeadObject` byte length matches declared size, store owner's RSA-wrapped AES key, finalize quota. |
| `GET` | `/files` | Bearer JWT | Paginated list of owned files (`folder_id`, `favorites_only`, `recent_only`, `trashed_only`, sorting). |
| `GET` | `/files/{id}` | Owner / Active Recipient | Fetch encrypted metadata and caller's wrapped AES key. |
| `GET` | `/files/{id}/download` | Owner / Active Recipient | Authorize download, log `FILE_DOWNLOAD_AUTHORIZED`, return presigned S3 GET URL + wrapped AES key. |
| `PATCH` | `/files/{id}` | Owner | Update re-encrypted filename/metadata or move between folders. |
| `DELETE` | `/files/{id}` | Owner | Soft-delete file to Trash. |
| `POST` | `/files/{id}/restore` | Owner | Restore file from Trash. |
| `DELETE` | `/files/{id}/permanent` | Owner | Permanently remove S3 ciphertext object + PostgreSQL record and free quota. |
| `POST` | `/files/trash/empty` | Owner | Permanently purge all trashed files. |
| `POST`/`DELETE` | `/files/{id}/favorite` | Owner / Recipient | Add or remove file bookmark. |

## 4. Sharing, Folders, Monitoring & Admin

- `POST /api/v1/files/{id}/share`, `GET /api/v1/files/{id}/permissions`, `DELETE /api/v1/files/{id}/permissions/{user_id}`
- `GET /api/v1/shared/with-me`, `GET /api/v1/shared/by-me`
- `POST /api/v1/folders`, `GET /api/v1/folders`, `PATCH /api/v1/folders/{id}`, `DELETE /api/v1/folders/{id}`
- `GET /api/v1/storage/usage`, `GET /api/v1/audit/logs`, `GET /api/v1/audit/verify`, `POST /api/v1/audit/checkpoint`
- `GET /api/v1/admin/overview`, `GET /api/v1/admin/users`, `GET /api/v1/admin/files`
- `GET /health`, `GET /ready`
