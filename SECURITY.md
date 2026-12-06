# GoDrop security status

This repository is distributed under the MIT License; see [LICENSE](LICENSE).

GoDrop is unfinished; this document records current controls and limits, not a security certification.

## Current slice

- Native HTTP listener binds to `127.0.0.1:8080` by default. Configure `GODROP_ADDR` only in a trusted deployment environment.
- Initial administrator creation is one-time and transactional; no default credentials.
- Passwords use Argon2id (`m=19456,t=2,p=1`) with random salts. Passwords are not logged.
- Session tokens are cryptographically random; only SHA-256 token hashes persist in SQLite. Sessions expire after 12 hours and are revoked on logout or password change.
- Cookies are HttpOnly for the session, SameSite=Strict, Path=/; CSRF uses a separate readable cookie plus a matching request header and DB hash. Set `GODROP_SECURE_COOKIE=true` only when HTTPS is actually used.
- State-changing setup/login checks an included Origin against Host; authenticated mutations require a valid CSRF token.
- Login failures are limited in memory to five attempts per IP per rolling minute. This is process-local and resets on restart; do not treat it as adequate distributed brute-force protection.
- SQLite uses parameterized statements and foreign keys. Schema migration is transactional and rejects a newer schema version.
- Uploads are streamed through a bounded reader and SHA-256 hash into an exclusive, server-generated temporary file; publication refuses overwriting via hard-link creation. User filenames never form disk paths. Files are served as `application/octet-stream` attachments with `nosniff`.

## Storage limitations requiring remediation

Upload publication and SQLite metadata commit cannot form one atomic transaction. The application reserves per-user quota in SQLite before writing; uploads refresh a 24-hour reservation lease, and startup recovery removes expired reservations plus old exact-format staging objects and unreferenced blobs. Unknown files are preserved. Subprocess crash tests cover staging, object publication, and metadata commit. A second process recovery test verifies that an aged staging file belonging to a heartbeating upload survives; cancellation and lost-reservation tests verify abort and cleanup. Injected failures cover staged-object sync, object publication, metadata insertion, and a simulated error after successful metadata commit; this is not a real ambiguous SQLite commit test. Storage uses Go's `os.Root` for rooted upload publication, recovery cleanup, and downloads; downloads reject non-regular objects. Windows tests cover symlink escape, repeated symlink substitution during download, and junction rejection. Other platform/filesystem race cases, hard-link attacks, and hostile local processes with storage write access remain unverified. This does not guarantee power-loss atomicity. Login throttling remains process-local and is not shared across instances.

HTTP uploads require a session and CSRF token. Quota enforcement exists in storage, but quota changes have no admin endpoint or UI. The application has no file deletion, preview, or public shares.

## Known gaps

- No independent security review, TLS server, reverse-proxy trust configuration, user disable/delete flow, or distributed rate limiter.
- File list, upload, and download routes require a session; authenticated mutations require CSRF validation. Other future file operations have not been implemented.
- Audit event failures on failed login are currently best-effort; audit retention and administrative audit UI are not implemented.
- Username enumeration and password-verification timing behavior need further review.
- Filesystem race hardening and cross-platform behavior for storage remain unverified; shares and XSS-safe previews are not implemented. Upload/download and quota enforcement exist in the current slice.
- SQLite/database files require operator-controlled access and backups. This slice does not encrypt data at rest or provide malware scanning.

## Reporting

No private vulnerability-reporting channel is configured yet. Until one is established, do not include sensitive user data in public issues; contact the repository owner through their verified GitHub profile.

## Local verification

Run `go test -count=1 ./...`, `go vet ./...`, `go test -race -count=1 ./...` on a CGO-enabled toolchain, and `govulncheck ./...` when available. A passing local test suite is not an independent audit or production-readiness assessment.
