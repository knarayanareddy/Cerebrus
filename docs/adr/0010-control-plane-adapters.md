# ADR-0010: Optional Go/PostgreSQL/React control plane

- Status: Accepted (v1.0)
- Date: 2026-12-29

## Context

The v0.1 core is a local CLI with SQLite and a loopback viewer. v1.0 adds a shared control
plane for multi-user operation, durable jobs, audit events and a web console, while keeping
the local CLI workflow dependency-free.

## Decision

- Keep the Python 3.12 standard-library core as the default product. It must work without
  Go, Node or PostgreSQL.
- Add the control plane as **separate subprojects**:
  - `controlplane/` in Go (REST/SSE, read-only GraphQL at `POST /api/v1/graphql`, auth,
    RBAC, job queue, static file serving for `console/dist`);
  - `console/` in React + TypeScript + Vite;
  - `migrations/0001_init.sql` for PostgreSQL 16 + pgvector;
  - `aegis/pgstore.py`, `aegis/outbox.py` and `aegis/worker.py` as optional Python adapters
    (lazy `psycopg` import) that talk to the same database.
- The control plane **never holds the operator signing key**. The worker and CLI do. The
  control plane enqueues approval/remediation/retest jobs; the worker validates the stored
  action, checks the signed RoE, and signs approvals.
- The v1 control plane serves a single tenant (`default`) per deployment. Tenant columns,
  tenant-bound approval signatures and fail-closed tenant filters exist and are tested, but
  multi-customer hosting requires a separate review.
- Authentication: username/password with scrypt hashes, hashed opaque session and API
  tokens, login rate limiting, roles `viewer`, `operator`, `approver`, `admin`. Tokens in
  the console live in `sessionStorage` only.
- The control plane exports Prometheus `/metrics` and request logs only (no OTLP spans);
  Python CLI/worker export OTLP spans/metrics/logs when configured.

## Consequences

- Users who only need the CLI need nothing beyond Python 3.12.
- Full-stack use adds Go, Node (build only) and PostgreSQL 16 + pgvector to the toolchain.
- Two implementations of storage and state machines exist (SQLite Python and PostgreSQL
  Go/Python). They are kept consistent by contracts, shared migrations and integration and
  full-stack smoke tests. Drift risk is mitigated by tests, not eliminated.
- Docker/Kubernetes manifests are examples only in this environment; they were validated
  structurally and never deployed here.
