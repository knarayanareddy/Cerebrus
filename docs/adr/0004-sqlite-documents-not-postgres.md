# ADR-0004: SQLite documents and append-only events instead of PostgreSQL

Date: 2026-12-28. Status: accepted for v0.1; **extended in v1.0 by ADR-0010**. SQLite remains the default local adapter (`aegis/store.py`); PostgreSQL 16 + pgvector is now an optional adapter and the storage for the Go control plane (`aegis/pgstore.py`, `controlplane/`, `migrations/0001_init.sql`). Statements below that say PostgreSQL is deferred apply to v0.1 only.

## Context

The brief proposes PostgreSQL with JSONB, a transactional outbox, and later pgvector memory. v0.1 must run locally with no external database and no third-party packages.

## Decision

Use SQLite (`aegis/store.py`) with two tables: `documents` (collection, object ID, tenant, engagement, JSON) and `events` (append-only, with triggers that abort UPDATE and DELETE). Decision documents are also append-only. Events are the authoritative audit trail. Keep the repository interface (`put/get/list/append_event/events/record_decision/load_budget/save_budget`) stable so a PostgreSQL adapter can replace it.

## Consequences

- Zero setup; a run directory is self-contained (`aegis.db` plus evidence files).
- No transactional outbox, queue workers, row-level security, or pgvector memory in v0.1. Resume is in-process and re-reads state from the store.
- The database file is a trusted local boundary protected by permissions (0600), not encryption. Multi-user concurrency is out of scope.

## Alternatives considered

JSONL files only (no queries, weak atomicity), PostgreSQL (too heavy for the v0.1 lab), in-memory store (no resume).
