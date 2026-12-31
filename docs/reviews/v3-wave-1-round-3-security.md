# V3 Wave 1 — Round 3 Security & Abuse Review

Date: 2026-12-31. Reviewer: fresh independent security/abuse critic. Scope:
working tree on `freebuff/production-roadmap` at implementation head `fb31356`
plus documentation updates.

**VERDICT: CHANGES REQUIRED**

## Finding

### Medium — Denied-run path still hides audit gaps and swallows total audit failure
- **Where:** `aegis/runner.py` `_denied` (around lines 917–985), especially the
  blanket `except Exception: pass` around the `run.failed` event and the
  hard-coded clean audit fields.
- **Why:** `_denied` ignored a gap marker returned by `_event`, never read
  `audit_status` for the scope, and suppressed `AuditWriteError` when both the
  event and marker failed. It always wrote `audit_degraded=false`, empty gap
  arrays, empty `audit_status_error` and exit 3. This contradicts
  `docs/ARCHITECTURE_V3_ADDENDUM.md` §3 and `docs/OPERATIONS.md` §9: a run with
  an audit gap is incomplete and exits `EXIT_INCOMPLETE` (6).
- **Reproduced with `/opt/homebrew/bin/python3.13`:**
  - Forced denied `run.failed` event failure with working marker: exit 3,
    manifest `audit_degraded False`, `audit_gap_ids []`, while the store held
    1 marker and `audit_status` reported degraded.
  - Pre-existing gap in the same scope plus denied run: manifest still clean,
    exit 3.
  - Double failure (`_GapWriteFailingStore` plus event failure): exit 3, clean
    manifest, `audit_status_error ""`, stored gaps 0, events 0 — the denial audit
    record was silently lost.
- **Required fix:** Capture gap IDs and `AuditWriteError`; read `audit_status`
  for the tenant/engagement scope; populate `audit_degraded`, `audit_gap_ids`,
  `audit_gaps`, `audit_status_error` and incomplete reasons; make manifest and
  `RunResult.exit_code` agree on `EXIT_INCOMPLETE` whenever a gap or failure is
  present, while keeping the schema-valid fields. For `persist=False` resume
  refusals, do not overwrite the earlier manifest but do not report the attempt
  as audit-clean. Add regression tests for denied event failure with marker,
  pre-existing gap, and double failure.

## Round-2 findings verified fixed
- R2-S1: denied manifest has all four audit fields; all `_write_outputs` paths
  include them and schema tests cover clean/degraded/denied manifests.
- R2-S2: `GoalStore.transition` emits one terminal event; full-snapshot rollback;
  `atomic_change` CAS rollback; `AUDIT_ROLLBACK_CONFLICT` preserves concurrent
  state. Guarded delete for failed creates keeps the documented narrow
  check-then-delete window (Low note).
- R2-S3: late audit degradation/read failure forces `EXIT_INCOMPLETE` across
  result, manifest, findings, SARIF and run record.
- Finalize failure handling and append-only `audit_gaps` guards work as
  documented.
- R2-S4: addendum/operations wording now describes a trusted store boundary,
  caller-enforced scope, and conditional rollback limits without absolute
  "no unaudited state" claims.

## Checks run
- `/opt/homebrew/bin/python3.13 -m unittest tests.test_audit_frontier tests.test_audit_transitions tests.test_proof_semantics tests.test_proof_harness tests.test_proof_plugins tests.test_proof tests.test_findings tests.test_truncation_visibility tests.test_store tests.test_planner tests.test_frontier` → 184 tests OK (skipped=1).
- `tests.test_pgstore` → 7 skipped locally (no PostgreSQL/DSN).
- Custom denied-path fault scripts described above.
- CI evidence for `fb31356` is recorded in
  `docs/reviews/v3-wave-1-ci-verification.md`.

## Low notes
- Failed-create guarded delete still has a narrow cross-process
  check-then-delete window (documented cap).
- `audit_gaps` first-write shape is not validated; malformed direct writes
  could fail later schema validation.
