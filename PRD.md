# GoDrop PRD

## Current implementation status
The first vertical slice now includes one-time administrator bootstrap, Argon2id password hashing, hashed server-side sessions, CSRF checks, per-process login throttling, logout, session expiry, password rotation, and administrator-created users. These controls are still under development and do not constitute a complete or independently audited security design.

## Overview
Self-hosted file management with authenticated users, streaming storage and expiring shares.

## Problem
Individuals and small teams need controlled file storage without a paid hosted dependency.

## Goals
- Stream files with bounded memory.
- Enforce user ownership on every file operation.
- Provide expiring, revocable file shares.
- Run as a native Go binary or container.

## Non-goals (MVP)
- Public multi-tenant SaaS, malware scanning, end-to-end encryption, cloud storage.

## Users and stories
- Owner: initialize an administrator without default credentials; manage users and files.
- Member: upload, organize, download owned files; create revocable shares.
- Operator: configure local storage, back up state, inspect readiness.

## MVP requirements
1. Server-rendered responsive file manager; accessible keyboard interaction.
2. Server-side sessions, secure password hashing, rate-limited login, CSRF defenses.
3. Owner-scoped file metadata and isolated physical storage identifiers.
4. Bounded streaming uploads, checksums, quotas and recoverable publication.
5. Authenticated range downloads; unsafe content served as attachment.
6. Expiring, revocable random-token shares; token hashes at rest.
7. SQLite migrations, audit events, health/readiness, graceful shutdown.

## Acceptance criteria
Every state-changing file operation is authenticated, owner-checked and covered by negative tests. Upload/download memory is bounded independently of file size. Interrupted writes reconcile without deleting unknown files. A fresh installation cannot use a default password.

## Non-functional and security
Loopback bind by default; bounded headers/body/concurrency; SQLite foreign keys and parameterized SQL; CSP and secure cookies; backup/restore procedure. Filesystem and DB updates are not jointly atomic and require recovery logic. No encryption-at-rest or malware scanning claims.

## Risks and mitigations
- DB/filesystem divergence: staged writes, explicit state and recovery tests.
- Disk exhaustion: request limits, reservation-based quotas, cleanup.
- IDOR/traversal: server IDs, ownership checks, safe rooted storage APIs.
- Single-host loss: documented offline backup/restore.

## Definition of Done
See `TASK.md`; all implementation and release gates require executed evidence, never inferred completion.
