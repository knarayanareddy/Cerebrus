# ADR-0014: Durable planner state, frontier leases, facts and provenance models

- Status: Accepted (v2 Wave 3)
- Date: 2026-12-30
- Roadmap items: V2-07, V2-08, V2-09, V2-10
- Related: `docs/ARCHITECTURE_V2.md`, `migrations/0003_planner.sql`, `aegis/models.py`

## Context

AGENTS.md rule 8 forbids edits to `aegis/models.py` unless the change is a deliberate
contract change with an ADR when it changes trust semantics. Wave 3 (V2-07..V2-10)
adds a durable goal/intent/fact/frontier engine, versioned semantic memory, and a
recording egress proxy plus browser runtime. These need shared data shapes,
store collection names, canonical event types, and a PostgreSQL migration.

The existing v1.0 `Intent` model is a minimal record. The v2 engine needs
restart-safe leases, fencing, dependencies, provenance links to actions and
evidence, and versioned embeddings. The existing `aegis/models.py` types stay
backward compatible; every new field has a default.

## Decision

1. **Additive model changes only.**
   - `Intent` gains optional fields: `goal_id`, `kind`, `parameters`, `depends_on`,
     `lease_owner`, `lease_expires_at`, `fence_token`, `attempts`, `max_attempts`,
     `priority`, `updated_at`. Existing constructors and callers stay valid.
   - New dataclasses: `Goal`, `Fact`, `EvidenceLink`, `AssetAnchor`, `EmbeddingIndex`.
     `Fact` always carries `action_id`, `intent_id`, `goal_id` and non-empty
     `evidence_refs` plus `provenance`. `Fact` is never authoritative for scope,
     approvals, findings or trust.
   - New constants: `GOAL_STATUSES`, `INTENT_STATUSES`, `FACT_KINDS`. Embedding
     version constants live in `aegis/memory.py` (`EMBEDDING_DIM`,
     `DEFAULT_EMBEDDING_MODEL`, `DEFAULT_EMBEDDING_VERSION`); mixed embedding
     versions are rejected in search (`EMBEDDING_VERSION_MISMATCH`).
2. **Canonical event types are additive.**
   New types: `goal.created`, `goal.updated`, `goal.completed`, `goal.failed`,
   `intent.created`, `intent.claimed`, `intent.completed`, `intent.failed`,
   `intent.released`, `fact.recorded`, `frontier.updated`, `memory.invalidated`,
   `embedding.reindexed`, `proxy.receipt`, `browser.session.started`,
   `browser.session.ended`.
3. **Store collections are additive.** New document collections: `goals`, `facts`,
   `evidence_links`, `anchors`, `intent_executions`, `embedding_index`,
   `proxy_receipts`, `browser_events`. Frontier intent state uses the existing
   `intents` collection (leases, fence tokens, dependencies); `intent_executions`
   stores durable per-intent execution results so a reclaimed intent does not repeat
   an executed action. SQLite `Store` keeps documents; PostgreSQL
   `migrations/0003_planner.sql` adds typed tables for `planner_goals`,
   `planner_intents`, `planner_facts`, `planner_evidence_links`, `asset_anchors`,
   `embedding_versions`, `proxy_receipts`, `browser_events`, alters `memories` for
   embedding version columns, and records version `0003`. `intent_executions` has no
   dedicated typed table yet; it uses the generic PostgreSQL document collection
   (`PgStore`) like SQLite.
4. **Trust semantics are unchanged.** Planner state, facts and memory cannot mint
   approvals, scope, findings, proofs or trust flags. The only action path stays
   `ActionBroker.execute` and `policy.evaluate_action`. Every lease claim uses the
   Wave 2 monotonic `fence_token`; a stale owner cannot commit goal, intent or fact
   state. Evidence links must point to existing evidence artifacts in the same tenant
   and engagement. Mixed embedding versions must fail closed in memory search.
5. **Deterministic mode stays the default.** The v1.0 fixed-role `run_scan` remains
   unchanged unless the caller opts into the planner engine. No model output can
   declare scope, approvals, or goal completion without evidence.

## Consequences

- Existing v1.0 tests and callers are unaffected because new fields are optional
  and new collections/tables are additive.
- PostgreSQL execution of `0003_planner.sql` and pgvector-backed V2-09 checks remain
  CI-only in this VM, and are labeled unverified until CI runs them.
- A future non-additive change to these models still needs its own ADR.
