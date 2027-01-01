# V3 Wave 1 — Round 2 Fix Record

Date: 2026-12-31. Scope: fixes for round-2 Security, Correctness & Assurance, and
Product & Provenance findings on `freebuff/production-roadmap` (base `b0c8565`).
**Status: fixes applied; round-3 fresh review pending.**

## Findings resolved

| Finding | Fix | Evidence |
|---|---|---|
| R2-S1 (High) — denied-run manifests miss required audit fields | `_denied` now emits `audit_degraded=false`, `audit_gap_ids=[]`, `audit_gaps=[]`, `audit_status_error=""`; schema validation added for denied/early-exit manifests; all manifest paths reviewed. | `aegis/runner.py`; `tests/test_truncation_visibility.py` |
| R2-S2 (High) — partial transition failure leaves committed event; rollback can overwrite concurrent writers | Goal transitions emit one event per transition and never roll back after any event commits. Existing-document rollback uses `atomic_change` compare-and-swap; failed creates use guarded equality-check delete; concurrent change raises `AUDIT_ROLLBACK_CONFLICT` and preserves newer state. Regression tests cover partial-event failure and concurrent claim/heartbeat during rollback. | `aegis/planner.py`, `aegis/frontier.py`; `tests/test_audit_transitions.py` |
| R2-S3 (High) — late audit degradation during output writing leaves exit code 0 | Runner now uses an authoritative audit read/finalization path; late degradation or audit-status read failure forces `EXIT_INCOMPLETE` consistently across result, manifest, findings JSON, SARIF, telemetry, run record and event payload. Regression test injects clean-first/raise-second read and asserts all outputs agree. | `aegis/runner.py`; `tests/test_audit_frontier.py` |
| AS-R2-01 (High) — finalize event failure leaves contradictory clean artifacts and no audit gap | All runner events route through durable audit-gap handling. A `run.completed` failure writes a marker and rewrites published outputs as audit-degraded incomplete; a double failure (event + marker) rewrites outputs as FAILED/incomplete with `executionSuccessful=false`. Tests assert result, manifest, findings, SARIF, run record and `audit_gaps` agree and no clean artifact remains. | `aegis/runner.py`; `tests/test_audit_frontier.py` |
| AS-R2-02 (Medium) — goal completion rollback leaves new `evidence_refs` | `GoalStore.transition` snapshots the full original goal before changing `evidence_refs` or any transition field; total failure restores the snapshot byte-for-byte. Regression test covers `COMPLETED` failure. | `aegis/planner.py`; `tests/test_audit_transitions.py` |
| R2-S4 (Medium) — addendum/operator docs overstate store scope and rollback | Corrected `docs/ARCHITECTURE_V3_ADDENDUM.md` and `docs/OPERATIONS.md`: store `atomic_change` operates on a trusted document boundary; `Frontier` callers enforce tenant/engagement scope; PostgreSQL asserts the active job fence in-transaction; rollback is conditional (CAS/guarded delete), may raise `AUDIT_ROLLBACK_CONFLICT`, and preserves newer concurrent state. Documented finalize failure handling. | `docs/ARCHITECTURE_V3_ADDENDUM.md`, `docs/OPERATIONS.md` |
| PP-R2-L1 (Low, optional) — duplicate handoff row | Removed the duplicate `aegis/proof_harnesses.py` entry from the later handoff row; each shared file has one handoff row. | `docs/EXPERTS_V3.md` |
| PP-R2-1 (Medium) — current-head CI/Security and GitHub description open | Pending branch push and CI/Security run on this commit; base `b0c8565` evidence stays labeled base-only. GitHub description remains a human-owned manual action; agents do not change GitHub settings. | Head CI evidence to be recorded in the Wave 1 closure record; manual-action checklist in `docs/ROADMAP_V3.md` |

## Verification run in this fix round

- `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
  → **1115 tests OK, 32 skipped** (0 failures).
- Targeted suites: planner/frontier/audit transitions 56 OK; audit/frontier 16 OK;
  runner/truncation/audit tests 62 OK.
- `py_compile` on changed modules; `git diff --check` clean.
- PostgreSQL concurrency/append-only/fence tests and current-head CI/Security
  remain unverified locally (no PostgreSQL server/DSN; no pushed branch yet).
- Residual limit recorded: guarded delete for failed creates still has a narrow
  check-then-delete window across processes because the store API has no
  conditional delete; existing-document rollback is true compare-and-swap.
