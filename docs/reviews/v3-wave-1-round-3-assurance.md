# V3 Wave 1 — Round 3 Correctness & Assurance Review

Date: 2026-12-31. Reviewer: fresh independent correctness/assurance critic. Scope:
working tree on `freebuff/production-roadmap` at implementation head `fb31356`
plus documentation updates.

**VERDICT: CHANGES REQUIRED**

## Findings

### 1. High — Audit gap created after output publication leaves clean manifest, findings/SARIF and exit 0
- **Where:** `aegis/runner.py` `_move_objective`, `_write_outputs` report-objective
  completion after manifest publication, and `_finalize`.
- **Why:** `_write_outputs` checked `audit_status` while building the manifest,
  published all outputs, then transitioned the `report` objective. `_move_objective`
  discarded the gap id returned by `_event`. If `objective.started` or
  `objective.completed` failed and the durable marker succeeded, the gap was
  recorded after the manifest/SARIF were published. `_finalize` did not re-read
  audit status after `_write_outputs`. The run returned clean status and exit 0
  with clean outputs on disk while `audit_gaps` contained a marker.
- **Reproduced** by failing only `objective.completed` for payload `role=\"report\"`
  on a clean deterministic `run_scan`: result `COMPLETED 0`, manifest
  `COMPLETED 0 False [] []`, gaps `[('objective.completed', 'report')]`.
- **Required fix:** Do not discard the audit-gap result from report-objective
  transitions; re-read audit status and rewrite all outputs/result as
  degraded/incomplete when a gap or read failure exists. Add a regression test
  failing the report objective's `objective.started`/`objective.completed` event
  and `run.completed`, asserting result, manifest, findings JSON, SARIF, run
  record and `audit_gaps` agree.

### 2. Medium — Denied-run manifest ignores audit failure and reports audit clean
- **Where:** `aegis/runner.py` `_denied` around lines 917–980.
- **Why:** `_denied` wrapped `_event` in a blanket `except Exception: pass`,
  discarded the returned gap id, and hard-coded clean audit fields. Reproduced
  with `append_event` failing on a denied scan: `DENIED_RESULT DENIED 3`,
  manifest `audit_degraded False`, gaps `['run.failed']`.
- **Required fix:** Capture the gap id / `AuditWriteError`, derive audit status
  before writing the denied manifest, and surface `audit_degraded`,
  `audit_gap_ids`/`audit_gaps`, `audit_status_error` and incomplete reasons.
  Add denied-run fault-injection tests for marker-success and double-failure
  paths.

## Round-2 findings verified fixed
- AS-R2-01: `run.completed` failure and double failure rewrite outputs as
  degraded/incomplete or FAILED/incomplete (the separate post-publication
  report-objective gap above remains).
- AS-R2-02: `GoalStore.transition` snapshots the full goal before mutating
  `evidence_refs`; rollback test passes.
- R2-S2: single terminal event per transition, conditional CAS rollback and
  concurrent-writer preservation tests pass.
- R2-S3: late audit-status read failure forces `EXIT_INCOMPLETE` across outputs.
- V3-01 proof caps, forged-payload rejection and schema tests pass.

## Checks run
- `/opt/homebrew/bin/python3.13 -m unittest tests.test_audit_frontier tests.test_audit_transitions tests.test_proof_semantics tests.test_proof_harness tests.test_proof_plugins tests.test_proof tests.test_truncation_visibility tests.test_pgstore` → 85 tests OK, 8 skipped (PostgreSQL skipped locally).
- PostgreSQL concurrency/append-only/fence behavior was not independently
  verified locally; CI evidence for `fb31356` is recorded in
  `docs/reviews/v3-wave-1-ci-verification.md`.
