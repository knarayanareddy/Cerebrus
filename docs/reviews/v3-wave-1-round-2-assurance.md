# V3 Wave 1 — Correctness & Assurance Critic — Round 2

Date: 2026-12-31. Scope: Wave 1 items V3-01 (proof semantics), V3-02
(verification/claims), V3-07 (audit/frontier) on branch
`freebuff/production-roadmap` against base `b0c8565`. Reviewed
`docs/reviews/v3-wave-1-round-1-{security,assurance,product}.md`,
`docs/reviews/v3-wave-1-round-1-fixes.md`, the full working-tree diff, the
published schema, migrations, tests, and documentation. Did not edit code or tests.

## 1. Area ratings

| Area | Rating | Reason |
|---|---:|---|
| Proof semantics and trusted-layer verification | 8/10 | Round-1 weak-oracle downgrade, `aegis-proof-v2`, hash/metadata checks, and `record_proof` rejection are consistent and well tested; browser/IDOR impact oracles remain explicitly capped. |
| Audit-gap durability and manifest truth | 5/10 | Schema, non-autonomous exit consistency, append-only markers, and rollback on planner/frontier total failure are fixed, but a runner finalize event failure still leaves published COMPLETED/clean artifacts with a FAILED run record and no audit-gap marker. |
| Frontier atomicity and cross-process claims | 8/10 | Capability fail-closed behavior and SQLite two-process claims are tested; PostgreSQL `atomic_change` and new PG tests look structurally sound but skipped locally. |
| Test strength and suite health | 8/10 | Full suite passes (1103 OK, 32 skipped); targeted proof/audit tests are meaningful. Missing a regression test for event failure during runner finalization. |
| Documentation and claim consistency | 7/10 | Proof docs, addendum, operator guidance, provenance, and ownership records were updated; stale v1/impact claims are gone. |

## 2. Findings

### AS-R2-01 — High: finalize event failure leaves contradictory published artifacts and no durable audit gap
- **Where:** `aegis/runner.py:346-369` (`_event` still calls
  `store.append_event` directly, without `append_event_with_audit_gap`),
  `aegis/runner.py:1202-1248` (`_finalize` writes the manifest/findings/SARIF
  through `_write_outputs` before calling `_event(..., "run.completed")`), and
  `aegis/runner.py:1463-1490` (outer `except` updates the run record and appends
  `run.failed` but never rewrites the published artifacts or creates an audit-gap
  marker).
- **Evidence:** Injecting a failure only on `run.completed` event append for a
  clean non-autonomous `run_scan` produced:
  - `RunResult`: `status='FAILED'`, `exit_code=1` (`EXIT_INFRA`),
    `error='RuntimeError: event store down at finalize'`, `manifest=None`.
  - On-disk `run-manifest.json`: `status='COMPLETED'`, `exit_code=0`,
    `audit_degraded=False`, `audit_gap_ids=[]`.
  - On-disk `findings.json`: `exit_code=0`, `incomplete=False`.
  - On-disk `findings.sarif`: `executionSuccessful=True`, `exitCode=0`.
  - Store run record: `status='FAILED'`, `exit_code=1`; events contain
    `run.failed` but no `run.completed`; `audit_gaps` list is empty.
  This contradicts the V3-07 acceptance that `result.exit_code`, manifest,
  findings JSON, and SARIF agree and that fault injection cannot produce a silent
  audit gap.
- **Why it matters:** A backend write failure after report staging publishes a
  clean, passing report while the run record says FAILED, and no durable
  audit-gap marker records the missing `run.completed` event. Consumers that
  read the report files can treat a failed run as clean.
- **Required fix:** Route runner event writes through the durable audit-gap
  helper (or emit/prepare audit state before publishing outputs), and make a
  finalize event failure fail closed across all published artifacts: either
  update/replace manifest/findings/SARIF with `FAILED`/incomplete status and
  `EXIT_INCOMPLETE`/`EXIT_INFRA` plus `executionSuccessful=false`, or write the
  run event before publishing outputs and do not publish clean outputs if it
  fails. Ensure an audit-gap marker is recorded whenever an event append fails.
  Add a fault-injection test for `run.completed` (and paused/cancelled) append
  failure asserting result, manifest, findings, SARIF, run record and
  `audit_gaps` all agree and no clean artifact remains on disk.
- **Acceptance check:** With only the finalize event write failing, the returned
  result, on-disk manifest, findings JSON, SARIF invocation, run record and
  `audit_gaps` marker all agree on non-clean failure/incomplete status; a clean
  run is unchanged.

### AS-R2-02 — Medium: goal completion rollback leaves new `evidence_refs` on the unconsumed goal
- **Where:** `aegis/planner.py:255-305` (`GoalStore.transition`). For
  `to_status == "COMPLETED"`, `doc["evidence_refs"] = sorted(set(refs))` is
  applied to the copy before `previous_doc = dict(doc)` is captured. If both
  `goal.updated` event append and audit-gap marker fail, `_rollback_goal`
  restores `previous_doc`, which already contains the new evidence refs.
- **Evidence:** With a store whose `audit_gaps` writes fail and
  `append_event` patched to raise on a goal transitioning `ACTIVE -> COMPLETED`,
  `GoalStore.transition` raised `AUDIT_WRITE_FAILED`, but the stored goal was:
  `status='ACTIVE'`, `status_reason=''`, `updated_at` unchanged, and
  `evidence_refs=['ev1']` present. The mutation was not fully rolled back.
- **Why it matters:** The V3-07 rollback guarantee says a total audit failure
  leaves no unaudited persisted state mutation. A non-completed goal now carries
  completion evidence that was never committed with a transition, which can be
  mistaken for audited completion state.
- **Required fix:** Snapshot the original goal document before any transition
  field changes (including `evidence_refs`) and restore that full snapshot on
  `AUDIT_WRITE_FAILED`. Add a regression test for a total audit failure during
  `COMPLETED` transition asserting `status`, `status_reason`, `updated_at` and
  `evidence_refs` match the pre-call document.
- **Acceptance check:** Fault-injection on `goal.updated`/`goal.completed`
  append and gap-marker failure leaves the stored goal byte-for-byte equivalent
  to its pre-transition state (and no ghost audit fields).

## 3. What was verified in this round

- `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
  → **1103 tests OK, 32 skipped** (0 failures).
- Focused suite:
  `tests.test_proof_semantics tests.test_proof_harness tests.test_proof_plugins tests.test_audit_frontier tests.test_truncation_visibility tests.test_planner tests.test_frontier tests.test_store`
  → **90 tests OK**.
- Doc/static tests (`tests.test_release_artifacts tests.test_deploy_manifests
  tests.test_pin_drift tests.test_compat_upgrade`) exited 0.
- `git diff --check` passed; stale grep found no current doc claiming
  `aegis-proof-v1` compatibility or weak-harness impact acceptance.
- New run-manifest schema clean and degraded validation tests pass.

## 4. What was NOT verified

- PostgreSQL `atomic_change`, append-only trigger, concurrency, stale-owner and
  active-fence tests were skipped locally because no PostgreSQL server/DSN is
  available; they need the PostgreSQL CI job (`tests/test_pgstore.py`, 7 local
  skips in the focused PG run).
- No working-tree CI/Security run exists yet; base `b0c8565` run evidence is
  not evidence for these changes.
- Go control-plane tests, console checks, Docker, Compose, kind, Playwright
  browser E2E, Linux sandbox/seccomp, live LLM/GitHub/Neo4j adapters and release
  workflows were not run in this round.
- No external target, upstream reference repository, XBOW or OWASP benchmark was
  run (authorized local-only scope).

## 5. Verdict

**CHANGES REQUIRED.** Fix AS-R2-01 (High) and AS-R2-02 (Medium) before Wave 1 can
close. PostgreSQL concurrency tests remain a CI-verification requirement, and the
existing V3-01 browser/IDOR impact-oracle cap remains explicit and must stay
recorded as a cap.
