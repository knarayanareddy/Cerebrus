# V3 Wave 1 — Round 1 Fix Record

Date: 2026-12-31. Scope: fixes for round-1 Security, Correctness & Assurance, and
Product & Provenance findings on `freebuff/production-roadmap` (base `b0c8565`).
**Status: fixes applied; round-2 fresh review pending.** No commit, push, merge or
GitHub-settings change made in this fix round.

## Findings resolved

| Finding | Fix | Evidence |
|---|---|---|
| S1 / AS-01 (Blocker) — manifest schema rejected new audit fields | Added bounded `audit_degraded`, `audit_gap_ids`, `audit_gaps`, `audit_status_error` to `schemas/run-manifest.schema.json` as required fields (kept `additionalProperties: false`). Added clean and audit-degraded schema assertions. | `schemas/run-manifest.schema.json`; `tests/test_truncation_visibility.py`; `tests/test_audit_frontier.py` |
| S2 / AS-04 / PP-1 (High/Medium) — docs still claimed weak harnesses could feed `IMPACT_DEMONSTRATED` and cited `aegis-proof-v1` | Updated `README.md`, `docs/ARCHITECTURE_V4.md`, `docs/THREAT_MODEL.md`, `docs/EVALUATION.md`, `docs/SUPPLY_CHAIN.md`, `docs/ARCHITECTURE_V2.md` and the registered tool description. Added `docs/ARCHITECTURE_V3_ADDENDUM.md`. Docs now state `xss_canary`/`reflected_canary`/`sql_canary` cap at `REPRODUCED`, `auth_diff` caps at `CORROBORATED`, all four are non-impact-capable, `aegis-proof-v2` is current, v1/versionless payloads fail closed, and only `proof.lab_demo` currently reaches `IMPACT_DEMONSTRATED`. | Stale-claim grep over `README.md`/`docs/*.md`; doc/static tests 79 OK |
| AS-02 (High) — default scan with pre-existing audit gap exited 0 | Runner now records audit degradation before exit-code/output generation so `result.exit_code`, manifest, findings JSON and SARIF `executionSuccessful` agree on `EXIT_INCOMPLETE`. Added a non-autonomous regression test with a pre-existing gap. | `aegis/runner.py`; `tests/test_audit_frontier.py` |
| AS-03 (High) — total audit failure left committed goal/frontier state | Goal create and frontier add/claim/complete/release roll back state when both event and gap-marker writes fail with `AUDIT_WRITE_FAILED`; no ghost goal/claimed intent remains. Tests assert state absence after double failure. | `aegis/planner.py`, `aegis/frontier.py`; `tests/test_audit_frontier.py` |
| AS-05 (Medium) — fact and planned-intent gap ids discarded | Fact documents receive audit-gap markers; goal documents receive gap ids for `frontier.updated` failures; tests cover discovery via gap collection and affected documents. | `aegis/planner.py`; `tests/test_audit_frontier.py` |
| S3 (Medium) — `audit_gaps` mutable/deletable | SQLite marks `audit_gaps` append-only with API rejection and update/delete triggers; PostgreSQL adds trigger in new `migrations/0005_audit_gaps_append_only.sql` (applied idempotently by `PostgresStore`). Added SQLite and PostgreSQL append-only tests. | `aegis/store.py`, `aegis/pgstore.py`, `migrations/0005_audit_gaps_append_only.sql`; `tests/test_audit_frontier.py`, `tests/test_pgstore.py` |
| S4 (Medium) — PostgreSQL `atomic_change` only single-connection tested | Added PostgreSQL two-connection `Frontier.claim()` exactly-once, stale-owner completion rejection, and active job-fence enforcement tests. These skip locally without PostgreSQL/psycopg and run in the PostgreSQL CI job. | `tests/test_pgstore.py` (locally skipped; CI unverified until head run) |
| PP-2 (High) — V3-01 partial acceptance not recorded | `docs/ROADMAP_V3.md` now marks V3-01 **PARTIAL/CAPPED** for Wave 1: weak-oracle downgrade, versioning and fail-closed trusted checks are done; class-specific browser-execution and two-identity IDOR impact oracles are deferred to V3-04/V3-06 with acceptance rows retained. | `docs/ROADMAP_V3.md`, `docs/ARCHITECTURE_V3_ADDENDUM.md` |
| PP-3 (Medium) — new frontier/audit contract undocumented | Added `docs/ARCHITECTURE_V3_ADDENDUM.md` documenting store `capabilities()`/`STORE_CAP_ATOMIC_CHANGE`, fail-closed `STORE_ATOMIC_CHANGE_REQUIRED`, explicit single-process `allow_process_local`, append-only `audit_gaps`, manifest fields, exit behavior and reconciliation cap. Linked from `README.md`, `docs/ARCHITECTURE_V2.md`, `docs/ARCHITECTURE_V4.md` and `docs/OPERATIONS.md`; README's cross-process claim is now capability-conditional. | `docs/ARCHITECTURE_V3_ADDENDUM.md`, `docs/OPERATIONS.md`, `README.md` |
| PP-4 (Medium) — provenance ledger only covered v0.1/v1.0 | Extended `docs/PROVENANCE.md` scope and ledger with v2/v3 modules, V2/V4/V3-addendum design inputs and clean-room/reuse status (AGPL semantics-only, no copied code). | `docs/PROVENANCE.md` |
| PP-5 (Medium) — expert ownership overlaps in same wave | Reworked `docs/EXPERTS_V3.md` with one-writer-per-file-per-wave rule and a cross-wave handoff table for `aegis/sessions.py`, `aegis/runner.py`, `aegis/policy.py`, `aegis/proof_harnesses.py` and other shared modules. | `docs/EXPERTS_V3.md` |
| PP-6 (Medium) — head CI and GitHub description open | Kept base `b0c8565` CI/Security/skip evidence explicitly labeled base-only; added a manual-action checklist for the repository description with exact required wording and human owner; no GitHub settings changed by agents. Current-head CI evidence will be recorded after branch push. | `docs/ROADMAP_V3.md`, `docs/RELEASE.md`, `README.md` |
| S5 (Low) — permanent audit-gap degradation trap | Documented as an explicit operational cap with reconciliation guidance in `docs/ARCHITECTURE_V3_ADDENDUM.md` and `docs/OPERATIONS.md`; no automatic reconciliation feature added in Wave 1. | Addendum §3, `docs/OPERATIONS.md` |

## Verification run in this fix round

- `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
  → **1103 tests OK, 32 skipped** (0 failures).
- `/opt/homebrew/bin/python3.13 -m unittest tests.test_release_artifacts tests.test_deploy_manifests tests.test_pin_drift tests.test_compat_upgrade`
  → **79 tests OK**.
- `py_compile` on changed modules; `git diff --check` clean.
- PostgreSQL concurrency/append-only/fence tests were skipped locally because no
  PostgreSQL server/DSN is available; they are added to the PostgreSQL CI job.
- No Go or console code changed in Wave 1; no Go/console checks rerun in this round.
- Working-tree CI/Security runs do not exist yet; round-2 review and CI on the
  pushed branch remain required before Wave 1 can close.
