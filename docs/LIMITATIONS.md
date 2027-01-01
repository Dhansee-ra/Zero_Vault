# ZeroVault — Known Limitations

1. **50 MiB Single-Part Upload Limit (Initial Release)**: Files are encrypted in memory as a single AES-256-GCM frame (`ZV1`) up to 50 MiB (`MAX_FILE_SIZE_BYTES=52428800`) to avoid browser memory exhaustion. Supporting multi-gigabyte files requires implementing chunked streaming encryption (`ZV2-CHUNKED`) + S3 Multipart Presigned URLs.
2. **Browser Trust Boundary**: In any browser-delivered web app, users trust the server (or CDN/SRI) to serve unmodified JavaScript. A compromised web server could inject malicious code to intercept unlocked keys. Desktop/mobile native clients or browser extensions with signed code provide stronger protection against server-side code injection.
3. **Metadata Visibility**: Ciphertext sizes, user emails, sharing relationships, folder hierarchy structure, and access timestamps are visible to the PostgreSQL database and backend API.
4. **Irreversibility of Lost Passphrase + Recovery Code**: If a user forgets their vault passphrase AND loses their optional 256-bit recovery code, ZeroVault cannot reset or recover encrypted files.
5. **Post-Share Revocation**: Revoking a recipient prevents future presigned download URL generation, but cannot remotely delete plaintext files or unwrapped AES keys already saved by the recipient prior to revocation.
6. **Client-Side Search Scope**: Searching filenames works over files decrypted into browser memory (up to the current paginated fetch of 200 items per view), because the backend cannot index encrypted filenames without server-side searchable encryption trade-offs.
7. **No Third-Party Security Audit**: This project has been verified with automated unit, integration, crypto, and E2E tests, not an independent external cryptographic audit.
