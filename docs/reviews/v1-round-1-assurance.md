# v1.0 Round 1 — Correctness & Assurance review

Reviewer: independent Correctness & Assurance reviewer
Date: 2026-12-29
Scope: `docs/ARCHITECTURE_V1.md` extension (Phase 08, R2/R3, LLM/memory, PostgreSQL, Go control plane, console, deploy).

**Rating: 6/10. Verdict: CHANGES REQUIRED.**
No Blocker found. Two High findings and four Medium findings must be fixed.

## What I ran

- `python3 -m unittest discover -s tests -t .` -> **660 tests OK** (skipped=8; all 8 are PostgreSQL tests skipped without `.tools/venv`).
- `.tools/venv/bin/python -m unittest tests.test_pgstore tests.test_outbox tests.test_memory` -> **41 tests OK** (real PostgreSQL 16 + pgvector).
- `PATH=.tools/go/bin:$PATH go test ./...` -> **OK** (`internal/api`, `internal/auth`). `go vet`/`go build` were clean in the earlier orchestrator run.
- `python3 -m unittest tests.test_worker tests.test_proof tests.test_findings tests.test_retest tests.test_remediation` -> **108 tests OK**.
- `python3 -m unittest tests.test_sandbox` -> **13 tests OK** (real unshare sandbox in this VM).
- Reproductions: worker payload/evidence-root script, negative-proof `record_proof` script (both below).
- Read code for runner/CLI/worker/Go API/console/skills/baseline/forge/remediation/retest.

## Verified sound (no action)

- Finding status machine still only uses `FIX_READY`/`RETEST_REQUIRED`/`FIXED`; Go `findingTransitions` and console `LEGAL_TRANSITIONS` mirror Python `ALLOWED_TRANSITIONS`.
- `record_proof` requires two distinct non-discovery proof action ids, a `proof.lab_demo` artifact, valid hash/ownership and an actor different from `created_by`.
- Remediation copies the source to a fresh worktree and never edits the original; generated regression test and project-test execution are reported honestly (`tests_passed=None` when no project tests exist); constraint checks cover files/lines/dependencies/secrets/new rule hits.
- Both forges are draft-only; GitHub flow verifies `draft: true`; no push/merge/review/protection calls.
- CLI pause/cancel tests actually assert exit `7` and exit `4` in subprocesses (`tests/test_cli_v2.py:186-220`); cancelled runs cannot resume.
- Baseline entries are validated in `run_scan` (`aegis/runner.py:672`); suppression matches only trusted dedup keys and is excluded from counts/exit.
- Go RBAC routes, SSE auth (not wrapped in the 30 s timeout middleware), SSRF-safe console path containment and GraphQL read-only schema look correct.
- Console builds (`console/dist/index.html` present) and typecheck passed in the Delivery/Frontend reports; I did not re-run npm.

## High

### H-1 `record_proof` accepts negative proof evidence and same-actor proof actions

- Files: `aegis/findings.py:660-760` (evidence validation at 716-751), `aegis/proof.py:216` (the only content check), `aegis/findings.py:133-146` (`_require_artifact` checks only existence/ownership/hash).
- Evidence: `record_proof` checks action ids/tool names but never reads the evidence payload. I reproduced the bypass with `tests.test_proof.ProofTestCase`: two artifacts containing `{"impact_demonstrated": false, "cleanup": "failed"}` from distinct actions, recorded with `actor="agent:prover"`, were accepted and the finding became `IMPACT_DEMONSTRATED`. Only `ProofRunner` currently checks `output.get("impact_demonstrated") is True` and uses a separate verifier actor.
- Impact: the trusted domain layer no longer owns the "evidence before severity" invariant for the top proof level. Any caller of `FindingService.record_proof` (future API, script, regression) can mark impact demonstrated without a successful, cleaned-up proof, and a prover can self-verify. This is exactly what AGENTS rule 4 forbids.
- Fix: in `record_proof`, load the redacted evidence text via `self.evidence_store.get_redacted_text(artifact)` for `proof.lab_demo` artifacts, parse JSON, and require `impact_demonstrated is True`, matching `rule_id`/`asset` (from the finding) and `cleanup == "sandbox_destroyed"` on at least two distinct proof actions (or one prover + one verifier action with distinct actors: actor must differ from `source.actor` of the prover artifact). Add negative tests: `impact_demonstrated: false`, cleanup failure, same-actor prover/verifier, matching rule mismatch. Keep `ProofRunner` checks as defence in depth.

### H-2 Worker silently ignores `encrypt_evidence` from API jobs

- Files: `aegis/worker.py:318-319` (`kwargs["encrypt_evidence"] = self.encrypt_evidence`), `controlplane/internal/api/handlers.go:456,552` (API accepts and enqueues `encrypt_evidence`), `schemas/openapi.yaml` RunCreateRequest, `aegis/worker.py:116` (cipher key only when `self.encrypt_evidence`).
- Evidence: a run job with `payload["encrypt_evidence"] = true` and a worker started without `--encrypt-evidence` passed `encrypt_evidence=False` to `run_scan` (I ran a direct `JobRunner` reproduction and got `{'encrypt_evidence': False}`). No code in `worker.py` reads `payload.get("encrypt_evidence")`.
- Impact: an operator requests encrypted evidence at rest through the API/OpenAPI contract and receives plaintext evidence with no warning. The manifest reports `encryption: "none"` only after the fact. Confidentiality expectation is broken silently.
- Fix: `use_encryption = bool(payload.get("encrypt_evidence", self.encrypt_evidence))` (decide whether the worker flag is a floor or default, document it), pass it to `run_scan`; add a `test_worker.py` test asserting the payload flag is forwarded and an end-to-end assertion that evidence files start with `AEGIS1` when requested.

## Medium

### M-1 Retest FIXED environment comparison is enforced by a synthetic wrapper, not by `FindingService`

- Files: `aegis/retest.py:444-505` (synthetic wrapper with `environment_digest = disc_digest`, `retest_environment_digest = actual`), `aegis/findings.py:625-635` (`_check_fixed` compares `run["environment_digest"]` from the run record for `retest_run_id` with the discovery digest).
- Evidence: `RetestWorker` creates a `runs` document with id `retest_...`, sets `status: COMPLETED` and copies the discovery digest into `environment_digest` after comparing only `asset`, `target_url`, `tool_versions` and requiring a changed `source_digest`. `FindingService` then checks that wrapper. The actual retest scan run (`scan_run_id`, `environment_digest` with the new source tree) is never checked by `_check_fixed`. The wrapper also becomes `finding.retest_run_id`, so the finding points to the wrapper, not the scan run.
- Impact: the FIXED invariant depends entirely on one worker's discipline; a future caller or bug that writes a wrapper/run document with `status: COMPLETED` and a copied digest can mark FIXED without the explicit asset/target/tool comparison or source change. The digest fields also become misleading (`finding.retest_environment_digest == discovery_environment_digest` even though the source tree changed).
- Fix: stop overloading `environment_digest`. Store the real scan run id and comparison result in the wrapper (`kind: "retest"`, `source_run_id: scan_run_id`, `comparison: {asset_match, target_url_match, tool_versions_match, source_changed: true, discovery_digest, retest_digest}`) and make `_check_fixed` validate: the referenced run is either the completed scan run or a `kind="retest"` wrapper whose `source_run_id` exists, is COMPLETED/engagement/tenant-matching, whose `comparison` booleans are all true with `source_changed` true, and whose `environment_digest` is the actual retest digest. Keep `retest_environment_digest` as the real retest digest and add a test that a forged wrapper without `comparison`/changed source is rejected. (Schema change to `Finding` is not needed; the wrapper carries the extra data.)

### M-2 Worker evidence root diverges from run evidence root

- Files: `aegis/runner.py:728-731` (`EvidenceStore(out_path / "evidence-store")`), `aegis/worker.py:89` (`evidence_root = out_root / "evidence-store"`), `aegis/worker.py:130-143,249-323` (runs use per-run `out_dir = runs/<run_id>`), `aegis/worker.py:385-390` (`findings_service()` uses the shared root), `aegis/findings.py:144-145`.
- Evidence: I ran a real source scan under `<out_root>/<run_id>` and then created `JobRunner(store, out_root=out_root)`. `runner.evidence_store(out_dir)` verified the run artifact, `JobRunner.evidence_store().verify(artifact)` returned **False**, and `JobRunner.findings_service()._require_artifact(...)` raised **`FindingError: EVIDENCE_INVALID`**.
- Impact: worker-side services that validate run evidence (evidence-required finding transitions, proof upgrades, evidence verification/decryption, future jobs) fail against evidence produced by control-plane runs. Today the generic transition endpoint cannot pass verification refs anyway (see M-3), so this is partly latent, but it makes the control-plane evidence flow inconsistent and blocks fixing M-3 cleanly. `--evidence-root` only works if manually pointed at one run directory, which cannot work for multiple runs.
- Fix: make the evidence root single and shared for control-plane runs. Add an optional `evidence_dir`/`evidence_root` parameter to `run_scan` (default stays `<out_dir>/evidence-store` for v0.1 compatibility) and pass `self.evidence_root` from the worker; the worker should never create a second `EvidenceStore` at a different root for the same artifacts. Add a worker integration test (SQLite or pgserver) that scans through `JobRunner` and then verifies the run artifact and performs an evidence-checking transition.

### M-3 Generic transition API/console offers moves that can never succeed

- Files: `controlplane/internal/api/handlers.go:29-40` (mirrors all edges), `handlers.go:750-780` (accepts only `to_status`/`reason`, enqueues `finding_transition`), `aegis/worker.py:375-400` (calls `transition` with no `verification_evidence_refs`, `verification_action_id`, `retest_run_id`, `retest_evidence_refs`), `aegis/findings.py:410-470` (VALIDATED requires refs), `aegis/findings.py:602-656` (FIXED requires retest args), `console/src/views/Findings.tsx:416-440` (renders a button for every `nextStatuses` target, including `VALIDATED` from TRIAGE and `FIXED` from RETEST_REQUIRED).
- Evidence: code path inspection. A `POST /api/v1/findings/{id}/transition {"to_status":"VALIDATED"}` from TRIAGE always becomes a worker job failing with `VALIDATION_EVIDENCE_REQUIRED`; `RETEST_REQUIRED -> FIXED` always fails with `RETEST_RUN_MISSING`/`RETEST_EVIDENCE_REQUIRED`. The console shows both buttons with only a muted note that unproven moves fail; no job status/failure is shown.
- Impact: operators can trigger legal-looking moves that always fail asynchronously; failures are invisible in the UI (no job read endpoint), and the API contract advertises transitions it cannot satisfy.
- Fix: separate automated/evidence-gated transitions from human-only transitions. Either (a) have the API reject `TRIAGE->VALIDATED` and `RETEST_REQUIRED->FIXED` with `409 TRANSITION_REQUIRES_AUTOMATION` (the Verifier and RetestWorker own those edges), and have the console hide/disable them with an explanation; or (b) accept and authorize `verification_evidence_refs`/`verification_action_id`/`retest_run_id`/`retest_evidence_refs` from a named human actor and pass them through the job. Add tests for both rejection paths.

### M-4 Queue jobs have no lease, reclaim or retry for `RUNNING`

- Files: `aegis/pgstore.py:544-561` (`claim_job` selects only `status='QUEUED'`, marks RUNNING), `aegis/worker.py:209-219` (loop), `controlplane/internal/api` (no job read/retry endpoint registered in `server.go:130-176`), `migrations/0001_init.sql` jobs table (no lease/heartbeat column).
- Evidence: code inspection. A worker crash after `claim_job` leaves the job `RUNNING` forever. There is no `GET /api/v1/jobs`, no retry/reclaim, and the run may remain `RUNNING`; the only recovery is operator-driven `resume`, which enqueues a new job but leaves the stale one stuck. On failure, jobs are terminal `FAILED` with no retry.
- Impact: at-least-once/restart semantics described for the control plane are incomplete; stuck jobs are invisible except in SQL, and queue depth/outbox metrics cannot distinguish a live job from an orphaned one.
- Fix: add `lease_expires_at`/heartbeat to `claim_job` and reclaim expired `RUNNING` jobs (bounded attempts), expose `GET /api/v1/jobs/{id}` (and at least lifecycle events), and add a worker heartbeat test plus a stale-claim reclaim test in `tests/test_pgstore.py`. At minimum, document the manual recovery and add a startup recovery pass that requeues jobs older than a threshold.

## Low / Notes

- **L-1 Baseline signatures are not verified by `run --baseline`.** `aegis/cli.py:504` loads the JSON directly; `aegis/baseline.py:109-118` verification exists only in the separate `baseline verify` command. A signed baseline can be edited and still accepted. Fix: when `signature` is present, verify with the loaded key in `run_scan`/CLI and fail closed on mismatch (or explicitly reject signed baselines without a key).
- **L-2 Fixed temp filename in Go control writes.** `controlplane/internal/api/handlers.go:570-590` (`writeFileAtomic`) writes `path + ".tmp"`; two concurrent pause/cancel requests can collide/overwrite before rename. Use a unique suffix (`os.CreateTemp` in the same dir) and fsync.
- **L-3 Untrusted skill packs accepted when no trust list is supplied.** `aegis/skills.py:450-467,495-503`: with `trusted_keys=None`, `load_skill` returns `signature_verified=True, trusted=False` without error. Consumers must check `.trusted`; make sure CLI/`skill verify` prints and exits on untrusted unless explicitly allowed. (Contract-consistent, but easy to misuse.)
- **L-4 Worker `finding_transition` job does not check that `from_status` still matches.** Go includes `from_status` in the payload (`handlers.go:780`), but `worker.py:375` ignores it. `FindingService` enforces the real graph, so this is safe, but a queued move can apply to a finding that changed in between (e.g., queued `FALSE_POSITIVE` after a new validation). Consider optimizing the check or documenting it.
- **L-5 Console verify was build/typecheck only.** I did not click through the console in a browser against a running control plane; API shapes were inspected and the hydrate/smoke path in `controlplane/scripts/integration_smoke.py` passed in the earlier run.

## Test quality notes

- Good coverage overall: 660 Python tests, 41 PostgreSQL-backed tests, 13 sandbox tests, Go handler/auth tests, deploy manifest checks, console helper tests.
- Missing tests that would have caught H-1, H-2, M-2 and M-3: negative proof-evidence acceptance at `FindingService`, worker payload `encrypt_evidence` forwarding, worker run→transition/evidence verification across the real evidence-root layout, and API/console rejection of automation-only transitions.
