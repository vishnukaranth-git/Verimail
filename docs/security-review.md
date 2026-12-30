# VeriMail Security Review

## Controls Implemented
- **Authentication & RBAC**: Signed HMAC-SHA256 access/refresh tokens (`app/security/auth_rbac.py`), role checks (`user`, `admin`), constant-time signature & admin key verification (`hmac.compare_digest`), token expiry and type enforcement.
- **API Security**: Strict Pydantic validation, CORS allowlist, security headers middleware (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`, `Permissions-Policy`, HSTS in production), sliding-window API rate limiting, and structured non-sensitive error responses.
- **SQL Injection Protection**: SQLAlchemy 2.0 parameterised ORM queries throughout; no raw string-interpolated SQL.
- **SSRF & Redirect Protection**: Structural blocking of private, loopback, link-local, metadata, and obfuscated IPv4 targets; static analysis of open redirects, `@` userinfo spoofing, and dangerous URI schemes (`javascript:`, `data:`, `vbscript:`).
- **Upload Security**: Extension allowlist, MIME & magic-byte verification, size limits, filename sanitization, PDF risky marker inspection (`/JS`, `/Launch`, `/OpenAction`, `/EmbeddedFile`), DOCX zip-bomb/path-traversal/macro checks, image decompression-bomb pixel cap, and guaranteed temp file deletion unless retention is explicitly authorised.
- **Privacy**: Consent-gated reporting (`consent_given=true`), forbidden metadata key stripping (no full email bodies in shared registry), HMAC-hashed reporter/user IDs, separated private `UserReport` / `ScanHistory` tables, account data deletion endpoint (`DELETE /api/v1/account/data`), and security event logging that strips secrets/bodies.

## Remaining Risks & Required Actions Before Production
1. **Replace in-memory stores with PostgreSQL/Redis**: `AttachmentScanStore`, `UrlScanStore`, `UnifiedScanStore`, `ScanCache`, and `RateLimitMiddleware` currently use in-memory structures for local/single-worker execution. Move them to PostgreSQL/Redis for multi-instance production deployments.
2. **External TLS / Reverse Proxy**: Terminate HTTPS at a reverse proxy (Nginx, Caddy, Cloudflare, or cloud load balancer) and enforce HTTP→HTTPS redirects.
3. **Key Management & Rotation**: Store `SECRET_KEY`, `GMAIL_TOKEN_ENCRYPTION_KEY`, `ADMIN_API_KEY`, and database credentials in a secrets manager (e.g., Secret Manager, Vault, AWS Secrets Manager) with periodic rotation.
4. **Google OAuth Verification**: Production Gmail scopes (`gmail.readonly`) require Google OAuth verification and a published privacy policy.
5. **Malware / Antivirus Scanning**: Attachment scanning inspects structure and text safely but does not replace a dedicated AV engine (e.g., ClamAV) for zero-day binary exploits.
6. **Live Integration Verification**: Full end-to-end verification against live PostgreSQL, Redis, Celery workers, external DNS/RDAP, and real Gmail OAuth credentials has not been executed in this environment.
