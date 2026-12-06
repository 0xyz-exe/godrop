# GoDrop task ledger

## Completed slices
- [x] Go module, loopback server, security headers, health/readiness endpoints, graceful shutdown.
- [x] SQLite migration ledger and schema for users, sessions, audit events, files.
- [x] One-time transactional administrator setup; Argon2id password hashing.
- [x] Random session tokens with SHA-256 hashes at rest; strict SameSite cookies; CSRF double-submit verification and Origin check.
- [x] Login throttling (in-memory, per-process); logout; expiry; password-change session revocation.
- [x] Administrator-only account creation; transactional audit for admin-created users.
- [x] Auth tests: one-time/concurrent setup, session hashing/expiry, CSRF, throttling, role boundaries, password changes, logout.
- [x] Owner-scoped file streaming uploads, bounded request/body size, generated storage IDs, checksums, metadata; listing/download with Range.
- [x] SQLite migration adds per-user quota and persistent upload reservations; upload size is reserved before writing; reservations reconcile with metadata transaction.
- [x] Recovery cleans old exact-format staging files, unreferenced blobs, stale reservations; preserves unknown files.
- [x] Storage tests: streaming checksums, hostile names, size limit, owner isolation, HTTP upload/list/range; orphan cleanup, unknown-file preservation, concurrent quota reservation.

## Remaining
- [x] Real subprocess termination/reopen/recovery at upload staged, published-before-metadata, and committed-metadata checkpoints; successful prior objects preserved.
- [x] Exercise upload filesystem/database fault injection: staged-object sync, object publication, metadata insert, and simulated lost commit acknowledgement; verify committed/uncommitted state and cleanup.
- [x] Review multi-process recovery coordination and reservation expiry: second-process startup recovery preserves an aged-but-heartbeating active upload; cancellation and lease-loss abort tests pass.
- [ ] Expand fault injection to metadata transaction begin/commit errors and real SQLite I/O/connection failure ambiguity. File-backed driver-wrapper tests cover both definite pre-commit failure (metadata absent after reopen, recovery removes orphan blob) and commit success with lost acknowledgement (metadata/blob survive reopen). These simulate transaction outcomes, not underlying SQLite I/O failure.
- [ ] Add quota management endpoint/admin UI; `Store.SetQuota` is an internal API only.
- [ ] Add folders, file rename/move/delete, shares, safe preview.
- [x] Use Go `os.Root` for rooted upload publication, recovery cleanup, and downloads; test symlink escape, repeated symlink substitution, and Windows junction rejection locally.
- [x] Bound HTTP request read/write lifetime (5 minutes) while retaining streaming upload/download support; no absolute body-size reduction.
- [x] Bound failed-login audit rows to 10,000 and 30 days; failed-login events remain best-effort.
- [x] Stop evicting active per-IP login throttles at map capacity; expired entries are pruned and capacity overflow triggers a one-minute global fail-closed throttle.
- [ ] SQLite DB/WAL/SHM restrictive permissions: modernc SQLite uses filesystem-created files; POSIX mode and Windows ACL behavior not verified in this environment. Ensure private deployment directory ACLs/modes before production use.
- [ ] Slow-client HTTP read/write deadline regression tests; deadline values are configured but protocol-level slow-client behavior remains unverified.
- [ ] Independent re-review of these security remediations pending task `t_1c6f0c4a`.
- [ ] Genuine SQLite I/O ambiguity and broader filesystem race review remain open; existing file-backed driver-wrapper tests simulate transaction outcomes only.
- [ ] Do not publish, commit, or deploy until independent review and remaining security gates are addressed.
- [ ] Verify remaining filesystem race cases across supported OS/filesystem combinations; hard-link and hostile-local-writer risks remain.
- [ ] Improve distributed login rate limiting; currently in-memory, per process.
- [x] Add cancellation and lease-loss tests; cancellation closes `io.Closer` upload sources, heartbeat failure aborts upload.
- [ ] Add malformed request tests, Range security tests.
- [ ] Build UI, complete docs/OpenAPI, Docker, E2E/screenshots, stable release.
- [x] Publish reviewed MVP source/docs and Linux race workflow; public repository verified at https://github.com/0xyz-exe/godrop.
- [x] Select MIT license with author approval; local `LICENSE` file added. Publishing the license change remains pending explicit authorization.


## Environment and evidence
- Go 1.27.4 is extracted under Hermes scratch; not installed system-wide.
- Docker engine is not running.
- Public repository: https://github.com/0xyz-exe/godrop; MIT license added with author selection (no license was implied before that choice).
- Final local verification (Windows, Go 1.27.4): `go fmt ./...`, `go mod verify`, `GOFLAGS=-buildvcs=false go build ./...`, `go test -count=1 ./...`, `go vet ./...`, and `git diff --check` passed on published source commit `64b734ead40cc31c7156fd3407533a36bb065c38`. The full suite includes symlink escape, 200-iteration symlink substitution, and Windows junction rejection tests. Secret-pattern scan found no matches in publishable source/docs/config; `.env`, DB files, coverage output, and `/godrop` binary are ignored. Linux `go test -race ./...` passed in GitHub Actions run [47639185367](https://github.com/0xyz-exe/godrop/actions/runs/47639185367) for that exact commit; local Windows race testing remains unavailable because CGO requires a C compiler not installed on this host.
- Crash-recovery subprocess cases (`stage`, `publish`, `metadata`) passed; multi-process active upload recovery passed with a stale stage file and refreshed reservation.
- Upload cancellation and forced reservation loss tests passed; closable readers are interrupted, reservation loss aborts upload and cleans artifacts.
- Filesystem/DB fault-injection tests passed for staged-object sync, object publication, metadata insert, and simulated lost commit acknowledgement. File-backed reopen test confirmed committed metadata/blob survive the simulated post-commit error. Genuine SQLite ambiguous commit remains unverified.
- Concurrent quota reservation test: one of two simultaneous 10-byte uploads succeeds under a 10-byte quota; usage=10, reservations=0.
- Local race tests remain unrun: Windows Go requires CGO and no C compiler is available. `.github/workflows/test.yml` exists locally; no remote is configured, so GitHub CI is pending explicit publication authorization.
- Earlier live isolated service test passed: readiness, first-run setup, CSRF-protected upload, owner-scoped listing, Range download (206), unknown ID (404).
- No browser UI E2E, container, published workflow, remote CI, release, or deployment evidence.
