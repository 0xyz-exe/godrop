# GoDrop — Secure File Server

> Secure file storage, effortless sharing, powered by Go.

GoDrop is an in-progress self-hosted file server. The current slice provides SQLite-backed one-time administrator initialization, Argon2id password hashing, hashed server-side sessions, CSRF protection, login throttling, password changes with session revocation, administrator-created accounts, owner-scoped streaming uploads, per-user quota reservations, startup recovery, file listing, and authenticated Range downloads. Sharing, complete file management, and UI remain unimplemented. Do not deploy this as a finished file server.

## Project preview

**Rendered terminal transcript from a live local API demo** (synthetic account and file content; not a graphical UI screenshot).

![GoDrop local API demo — rendered terminal transcript](docs/screenshots/godrop-api-demo.png)

GoDrop currently has no graphical UI. This preview shows real health, setup, upload, list, and download responses from a disposable loopback instance; the terminal-style image is explicitly rendered from those observed results.

## Current status

- Go module: `github.com/0xyz-exe/godrop`
- Loopback listener (`127.0.0.1:8080` by default); SQLite defaults to `godrop.db`.
- `/healthz`, DB-backed `/readyz`, authentication API, file upload/list/download endpoints, basic security headers, graceful shutdown.
- Upload size: `GODROP_MAX_UPLOAD_BYTES` (default 104857600 bytes); default per-user quota is 1073741824 bytes; storage directory: `GODROP_STORAGE`.
- Startup recovery removes stale exact-format temporary uploads, unreferenced blob objects, and stale quota reservations older than 24 hours. Unknown files are preserved.
- Quota is atomically reserved before streaming; simultaneous uploads cannot reserve more than the remaining user quota. Per-user changes are currently available through the internal `Store.SetQuota` method; no admin API/UI yet.
- Run: `go run ./cmd/godrop`
- Test: `go test ./...`
- First-run setup: `POST /api/v1/setup` with JSON `{"username":"admin","password":"use-a-long-unique-password"}`.

See [PRD.md](PRD.md), [TASK.md](TASK.md), and [LICENSE](LICENSE) (MIT).

## Security status
This is not production-ready. Password change and account creation API paths exist, but their full behavior needs stronger end-to-end and failure-path coverage. Use HTTPS before enabling `GODROP_SECURE_COOKIE=true`; this slice does not configure TLS.

## Author
Daniel Achmad Farizki · [GitHub](https://github.com/0xyz-exe)
