# v1.0 round 2 — Correctness & Assurance Review

Date: 2026-12-29
Reviewer: Correctness & Assurance Reviewer (independent round 2)
Scope: `aegis/`, `controlplane/`, `console/`, `migrations/`, `scripts/`, `deploy/`,
`README.md`, `docs/` including `docs/reviews/v1-round-1-fixes.md`.

## Rating and verdict

**Rating: 8/10. Verdict: FIX REQUIRED (documentation consistency items; one cross-cutting
security finding is already recorded in `v1-round-2-security.md`).**

All round-1 Assurance findings (A-H1..H2, A-M1..M4, A-L1..A-L5) are fixed in code and
covered by meaningful negative tests. The state machines, proof checks, retest comparison,
worker evidence handling, job leases, baseline verification and automation-only transition
rules behave as specified in the tests I ran. Remaining required changes are documentation
honesty/accuracy items and a few low-severity correctness/defense-in-depth notes.

## Required changes

### M-1 (Medium, documentation honesty/consistency): Console browser verification status contradicts itself

- `README.md:34` says the React console is "**not clicked through in a browser in this VM**".
- `console/README.md:88-92` says "The app was not clicked through in a browser against a
  live control plane in this environment; that check is left for the integration step."
- `docs/reviews/v1-round-1-fixes.md` (rows A-L5/P-M6 and the "Console browser check"
  section) records a partial click-through against a live Go + PostgreSQL + worker stack:
  login, dashboard, New Run (queued job polled to DONE, run COMPLETED/exit 2), findings
  list/detail, graph after reload, Approvals/Admin render, plus the engagement-picker
  staleness defect fixed afterwards in `console/src/App.tsx` (not re-clicked after the
  rebuild). It also lists unverified interactions (remediation/retest/approval job
  submission clicks, other screen sizes).
- These three statements cannot all be true. Update `README.md` status row and
  `console/README.md` "Verified in this environment" to match the fix record: partial
  browser click-through done, list what remains unverified (approval/remediation/retest
  submission clicks, other viewports, the post-rebuild picker refresh). Keep the
  limitation wording; do not overstate.

### L-1 (Low, documentation evidence): Round-1 fix record cites non-existent test modules

`docs/reviews/v1-round-1-fixes.md` cites `tests/test_gateway_v1.py`, `tests/test_cli_v1.py`,
`tests/test_proof_v1.py`, `tests/test_baseline.py`, `tests/test_sandbox_v1.py` and
`tests/test_retest_v1.py`. None exist. Actual files (verified by test run):
`tests/test_gateway_v2.py`, `tests/test_cli_v2.py` (+ `tests/test_specialists.py`),
`tests/test_proof.py`, `tests/test_runner_v2.py` + `tests/test_report_baseline.py` +
`tests/test_cli_v2.py` (baseline), `tests/test_sandbox.py`, `tests/test_retest.py`,
`tests/test_findings.py` (retest/proof), `tests/test_worker.py`. Correct the fix record so
evidence maps to real files. (`v1-round-2-security.md` reports the same issue.)

### L-2 (Low, README accuracy): Proof actions do not share "the same signed action hash"

`README.md:121` says `prove prepare` prints two actions "with different ids and the same
signed action hash". `aegis/proof.py:138-160` creates prover and verifier actions with
different canaries (`prover.parameters["canary"] != verifier.parameters["canary"]`) and
records `action_hash(action)` per action, so the two action hashes differ. Each approval is
bound to its own action hash. Change the wording to "two distinct actions with distinct ids
and action hashes (one prover, one proof verifier); each needs its own strong approval".

## Round-1 Assurance findings verification

| ID | Status | Evidence |
|---|---|---|
| A-H1 / S-M2 | Fixed | `aegis/findings.py:711-872` re-reads both `proof.lab_demo` redacted artifacts and requires two distinct actions/actors, `impact_demonstrated is True`, `cleanup == "sandbox_destroyed"`, matching rule/asset/finding, independent recording actor. Negative tests in `tests/test_proof.py` (one proof + verifier action, negative impact, failed cleanup, wrong rule/asset/finding, same actor) pass. |
| A-H2 | Fixed | `aegis/worker.py:420-434` honors payload `encrypt_evidence` boolean, validates non-bool, requires runner support, and fails before scanning if key cannot derive cipher key; default flag documented at `aegis/worker.py:22` and `:792`. `tests/test_worker.py:424,463,479` cover forwarding, unsupported runner and real encrypted run. |
| A-M1 | Fixed | `aegis/retest.py:352-389` records `comparison` with `asset_match`/`target_url_match`/`tool_versions_match`/`source_changed`, discovery/retest digests and changed source digests; `aegis/findings.py:622-690` validates `kind == "retest"` wrappers, distinct COMPLETED scan run, engagement/tenant match, all comparison booleans, digests, and changed source tree, storing the real retest digest. Tests: `tests/test_findings.py:850` forged wrapper without comparison rejected; valid retest tests pass; `tests/test_retest.py` passes. |
| A-M2 | Fixed | `aegis/worker.py:433-434` passes `evidence_root=self.evidence_root`; `evidence_store()` uses the same root (`:98-99,160-177`). `tests/test_worker.py:479` runs a real scan through the worker, verifies encryption/shared evidence root and evidence-reading transition; passes. |
| A-M3 | Fixed | Go `controlplane/internal/api/handlers.go:808-815` returns `409 TRANSITION_REQUIRES_AUTOMATION` for `TRIAGE->VALIDATED` and `RETEST_REQUIRED->FIXED`; console `lifecycle.ts` hides automation-only moves and tests cover it; Go api tests and console tests pass. |
| A-M4 | Fixed | `migrations/0001_init.sql:67-75` adds `lease_expires_at` + index; `aegis/pgstore.py:558-641` implements `claim_job` (SKIP LOCKED, attempts+1, lease), `renew_job_lease`, `reclaim_expired_jobs` (requeue or FAILED at max attempts); worker heartbeat/reclaim tests (`tests/test_worker.py:551,575`) and real PostgreSQL tests `tests/test_pgstore.py:349,368` pass. Go `GET /api/v1/jobs/{id}` and `POST /api/v1/jobs/{id}/retry` match `schemas/openapi.yaml:264-289` and `api_test.go:978-1003`. |
| A-L1 / S-M4 | Fixed | `aegis/runner.py:670-695` verifies a signed baseline with the loaded key, fails closed with exit 5 / `INVALID_BASELINE: BASELINE_SIGNATURE_INVALID` when tampered or unsigned-key missing. Tests `tests/test_runner_v2.py:218-247` and `tests/test_cli_v2.py:268-280` pass. |
| A-L2 | Fixed | Go `writeFileAtomic` (`handlers.go:593-615`) uses `os.CreateTemp` in target dir, syncs, closes and renames, removing temp on error. |
| A-L3 / S-L3 | Fixed | CLI `skill verify` requires `--trust-key`/`--trust-file` by default, exit 3 with `SKILL_TRUST_REQUIRED`; `--allow-untrusted` explicit; `tests/test_cli_v2.py:321,347` pass. |
| A-L4 | Fixed | `aegis/worker.py:491-505` checks payload `from_status` against current finding and raises `STALE_STATE`; `tests/test_worker.py:596` passes. |
| A-L5 | Fixed (partial browser check) | See `v1-round-1-fixes.md` "Console browser check"; docs inconsistency is M-1 above. |

## Other correctness checks performed

- Exit codes and CLI notes (`README.md` command/exit tables) match `aegis/cli.py`:
  `remediate` maps `_INVALID_REMEDIATION_CODES` to 5 and otherwise `EXIT_INCOMPLETE` (6) for
  rejected/publish-failed; `retest` 0 for completed outcome and 1 for `ERROR`; `prove execute`
  returns 0 only when proved and `EXIT_INCOMPLETE` otherwise; `watch`/`memory`/`graph`/
  `triage`/`plan` checks align. `EXIT_INCOMPLETE` is 6 and `EXIT_INVALID` is 5 in
  `aegis/models.py`/CLI imports.
- `README.md` Quickstart 2 script calls
  `FindingService(store, ev).transition(finding_id, "RETEST_REQUIRED", actor=..., reason=...)`;
  the signature matches `aegis/findings.py:358-370` and `FIX_READY/VALIDATED -> RETEST_REQUIRED`
  are allowed without extra trusted-layer inputs.
- OpenAPI `/api/v1/jobs/{id}` and `/api/v1/jobs/{id}/retry` paths and shapes match Go
  handlers (`handleGetJob`, `handleRetryJob`, `RetryJob` conflict -> 409 `JOB_NOT_FAILED`);
  retry is role-gated (viewer 403) and tenant-filtered.
- Job reclaim increments attempts only at claim, requeues below max attempts, fails with
  `LEASE_EXPIRED` at max; `claim_job` uses `FOR UPDATE SKIP LOCKED` inside one statement.
- Approval consumption on PostgreSQL is a single conditional UPDATE
  (`aegis/pgstore.py:460-476`) and `consume only once`/race tests pass.
- Worker encryption derivation matches `run_scan`: both use
  `derive_key(key.material, "aegis-evidence-v1")`; encrypted runs through the worker were
  verified end-to-end in `tests/test_worker.py:479`.
- `aegis/evidence.py` handles both encrypted and plaintext artifacts by the artifact's
  `encrypted` flag, so a cipher-key-configured worker can still read plaintext artifacts.
- Full claim audit: Python suite **702 tests OK (skipped=8)**; focused suites (worker,
  findings, baseline, skills, CLI v2, proof, retest, gateway v2, sandbox, CLI/e2e
  remediation) **190 tests OK**; PostgreSQL `test_pgstore`/`test_outbox`/`test_memory`
  **43 tests OK**; `go -C controlplane test ./...` **OK**; console
  `npm run typecheck` + `npm test` **OK (8 tests)**. I did not rerun
  `scripts/full_stack_smoke.py`, `controlplane/scripts/integration_smoke.py`, console
  `npm run build`, or a browser session in this review.

## Cross-cutting finding from the parallel security review

`v1-round-2-security.md` reports a High authorization defect: any authenticated user with a
read role can call `POST /api/v1/tokens` with an arbitrary `tenant:<id>` scope
(`controlplane/internal/api/server.go:138`, `controlplane/internal/api/auth_handlers.go:291-307`,
`controlplane/internal/auth/auth.go` `EffectiveRole`), bypassing the tenant filter I
confirmed in reads. I independently confirmed the code path (no admin check on `tenant:`
scopes; token creation only validates role reduction). This is security-owned and must be
fixed before round 2 can close; after the fix, update `README.md:243` and
`console/src/views/Admin.tsx:190-194,431-433` to say tenant selection in token scopes is
admin-only. It does not invalidate the assurance state-machine checks above, but it does
contradict the threat-model claim that non-admin callers are strictly tenant-bound.

## Optional notes (no required change)

1. **EvidenceStore shared-blob mode collision** (`aegis/evidence.py:189-199`): content-
   addressed files are only written if absent. If the same plaintext is first stored
   encrypted and later unencrypted (or vice versa) in one engagement, the stored bytes and
   the artifact's `encrypted` flag can disagree and reads/verify fail closed. No plaintext
   leak; consider a per-mode filename or test when touching evidence storage.
2. **Worker tenant assertions** (defense in depth): `_handle_remediate`, `_handle_retest`,
   `_handle_finding_transition` and `_handle_approve_action` load by id without asserting
   job/payload tenant equals the target tenant. Go validates tenancy before enqueueing and
   the database is trusted; an explicit check would harden a compromised queue.
3. **Job fencing token**: a late-finishing worker can overwrite a reclaimed attempt
   (`finish_job` updates by `job_id` only). Documented as a residual limitation in the fix
   record and threat model; consider adding it to the README limits list too.
4. **README console status**: after fixing M-1, the README status table should still state
   that only a partial browser click-through was done and list unverified interactions.

## Verdict

Round-1 Assurance fixes are verified and the core state machines/evidence rules are sound.
Fix M-1 and L-1/L-2 (and the parallel security H-1) and align the documentation claims;
then this review has no further required assurance changes.
