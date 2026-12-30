# Wave 2 round 3 — Correctness & Assurance review

Reviewer: fresh Correctness & Assurance Critic (did not implement or fix Wave 2).
Date: 2026-12-30. Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06 after the
round-2 fixes (`docs/reviews/v2-wave-2-round-2-fixes.md`). Checked every round-2
finding (A2-01..A2-05, SEC2-2, SEC2-3) and looked for new defects.

Commands / probes run:

- `python3 -m unittest discover -s tests -t .` → `Ran 884 tests in 90.333s`,
  `OK (skipped=12)`, exit 0.
- Targeted: `tests.test_job_fence tests.test_worker tests.test_outbox
  tests.test_forge tests.test_e2e tests.test_e2e_remediation
  tests.test_evidence_encryption tests.test_cli_v2 tests.test_runner_v2` →
  `Ran 144 tests`, `OK (skipped=2)`, exit 0.
- Go: `GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test
  -count=1 ./...` in `controlplane/` → all packages `ok`, exit 0.
- Greps for stale limitation strings in runtime files and current docs; source
  inspection of the lease wiring (`aegis/runner.py:733-746,1150,1229,1279,1335`,
  `aegis/agents.py:58,151-152`, `aegis/worker.py:535-573`), the real-runner
  regression class (`tests/test_job_fence.py:1197-1350`), rekey persistence
  (`aegis/evidence.py:372-446`, `aegis/cli.py:790-845`) and its tests
  (`tests/test_evidence_encryption.py:389-470`).

## 1. Round-2 finding verification

| ID | Status | Evidence |
|---|---|---|
| A2-01 (Medium) | Fixed; one historical line remains (L3) | `aegis/runner.py:93` and `aegis/report.py:578` now say host/CIDR/repo by default plus optional signed-RoE port/protocol/method entries; `tests/test_e2e.py:120` updated. `docs/PRODUCT_CHARTER.md` scope/sandbox/limits text and `docs/UPSTREAM_MAPPING.md` rows 2/3/11 and deferred list describe V2-03/V2-04 with the library-only/CI caveats. Grep finds no unqualified stale claim in README, AGENTS.md, runtime files, charter, upstream mapping, threat model or e2e test (charter line 68 is qualified: default sandbox has no seccomp, library-only opt-in profile exists). |
| A2-02 (Medium) | Fixed | `tests/test_job_fence.py:1197-1350` adds `RealRunnerLeaseLossTests`: real `run_scan` lease loss before first action (0 actions, no manifest/findings/SARIF/report), mid-run loss (only `source.list` runs; the check in `agents._perform` before each action is what stops action 2, so removing it fails the test), loss before `_finalize` (no outputs/evidence-bundle), worker with real `run_scan` (outcome FAILED / STALE_FENCE_TOKEN, `stale: True`, no `job.completed`/`job.failed`), and worker classification of a stale failed result (no finish/events). `run_scan` returns `error="STALE_FENCE_TOKEN"` and writes no state after `lease_lost`. |
| A2-03 (Low) | Fixed | `tests/test_worker.py:546` uses `is_encrypted(path.read_bytes())` for plaintext files. |
| A2-04 (Low) | Fixed | `tests/test_job_fence.py:1-17` docstring describes both the in-memory/fake tests and `PgFenceTests`. |
| A2-05 (Low note) | Recorded residual | `EventBus.subscribe_durable` remains available and tested; no shipped service registers a durable consumer yet. Documented as a residual low note in the round-2 fix record; not required for this wave. |
| SEC2-2 (Medium) | Fixed | `aegis/runner.py:738-746` wraps `lease_check` in `_leased()` setting `lease_lost`; called at `_finalize` start before any coverage/manifest/report/evidence write, before each role, and before each broker action via `AgentContext.lease_check`. Outer handler returns `status=failed, exit=1, error=STALE_FENCE_TOKEN` without store writes or events. Covered by the real-runner tests above. |
| SEC2-3 (Medium) | Fixed | `EvidenceStore.rekey(..., store=...)` updates persisted `evidence` records via `save_artifact` and refuses tenant/engagement/hash mismatches (`REKEY_STORE_RECORD_MISMATCH`); CLI `evidence rekey --store/--store-dsn` reports `store_updated`. Tests cover legacy `AEGIS1` file + persisted record → rekey → new-key verify/get_raw succeeds, old-key fails, stale legacy record fails closed (`ENCRYPTION_LABEL_MISMATCH`), meta tamper fails, mismatch refused, and rekey without a store leaves the legacy record failing closed. README/THREAT_MODEL updated for `--store`/`--store-dsn`. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| V2-03 job fencing, side-effect ledger, outbox idempotency | 9/10 | Fence design, lost-lease stop through the real runner/agents, side-effect ledger, durable receipts and real PG tests are substantive; live PostgreSQL execution remains CI-only here. |
| V2-04 crypto, evidence, scope, sandbox | 9/10 | `AEGIS2` default, legacy read/verify, rekey with persisted-record update, method-aware policy+egress, optional native backend and scope ports are well tested; native crypto, rootless/gVisor and adversarial seccomp remain unverified here. |
| V2-06 release, CI, E2E | 8/10 | Unsigned-manifest fail-closed, trusted-key, injection, untracked-file, SBOM, version grammar and reproducibility fixes are tested; Docker/Kind/Playwright/Actions remain unverified until CI runs. |
| Test quality and fake-vs-live honesty | 9/10 | Real-runner lease tests fail if the agent/runner checks are removed; no tests weakened; fake-vs-live labels are accurate; stale counts only in trackers (L2). |
| Documentation consistency | 7/10 | README/threat model/charter/upstream mapping/runtime limitations are consistent; the round-2 fix record overstates the tracker update (L1), trackers keep a stale test count (L2), and the v0.1 addendum line is superseded (L3). |

## 3. Findings

No Blocker, High or Medium findings remain.

### L1 — Low note — Round-2 fix record claims the Wave 2 trackers were updated, but they still show round-1 status

- Files: `docs/reviews/v2-wave-2-round-2-fixes.md:24`,
  `docs/ROADMAP_V2.md:360-365`, `docs/EXPERTS_V2.md` §5.
- Evidence: the fix record says PR2-07 "Wave trackers updated with the V2-06 cap",
  but `docs/EXPERTS_V2.md` §5 still says "In review: round 1 fixes applied,
  re-review pending" and `docs/ROADMAP_V2.md` says "Round 1 fixes applied ...
  re-review pending" with no V2-06 cap. The cap itself is recorded in
  `docs/RELEASE.md:16-23`.
- Why it matters: the review record should match the tree. The wave is not closed
  yet, so the tracker state is expected to change at closure, but the fix record
  should not claim a change that is not in the files.
- Suggested action: at wave closure (after round 3), update the Wave 2 lines in
  `docs/ROADMAP_V2.md` and `docs/EXPERTS_V2.md` with the round-3 verdict and the
  V2-06 cap/residual risks, and correct the PR2-07 row in the round-2 fix record to
  say "updated at wave closure". Not a code or behavior change.

### L2 — Low — Tracker test count is stale (870 vs 884)

- File: `docs/ROADMAP_V2.md:364`.
- Evidence: the Wave 2 status line says "870 Python tests, 12 skipped"; the current
  suite is `Ran 884 tests ... OK (skipped=12)` (README already says 884).
- Suggested action: update the count together with L1 at wave closure.

### L3 — Low — v0.1 architecture addendum still requires the old limitation string

- File: `docs/ARCHITECTURE_MVP_ADDENDUM.md:222`.
- Evidence: the addendum says `run-manifest.json` limitations "must include ...
  \"host scope only, no port scope\"", while `aegis/runner.py:93` now says
  "scope is host/CIDR/repo by default; optional signed-RoE entries add port,
  protocol and HTTP-method limits". The addendum is the v0.1 contract, superseded
  by `docs/ARCHITECTURE_V1.md` and v2 docs, and round-2 did not edit it.
- Why it matters: a reader comparing the v0.1 contract with current manifests sees
  a contradiction, though the README, charter and threat model are correct.
- Suggested action: add a one-line "superseded by v1.0/V2" note at that bullet
  (or in the addendum header) without rewriting historical contract text. Low.

### L4 — Low note — residual finalize race and CLI `--store-dsn` close

- Evidence: `_leased()` runs at the start of `_finalize`; a lease lost in the short
  window between that check and the atomic output writes in a shared retry
  `out_dir` is not re-checked before those file writes (DB writes stay fenced and
  the worker post-check classifies the attempt stale). In `_cmd_evidence_rekey`,
  the PostgreSQL store opened with `--store-dsn` is not explicitly closed on
  exit (`opened_store` is false; the one-shot CLI process closes on exit).
- Why it matters: limited; no stale DB state and no test-guaranteed behavior is
  broken. The deterministic lease-loss cases are covered by the new tests.
- Suggested action: optional follow-up; a second `_leased()` immediately before
  `_write_outputs` and closing `run_store` regardless of backend would close both
  gaps. Not required to close Wave 2.

## 4. What was NOT verified

- **Live PostgreSQL 16 + pgvector.** No server or `psycopg` in this VM;
  `PgFenceTests` and the existing PG classes skip. Migrations 0001/0002
  execution, `FOR SHARE` fence checks, side-effect/receipt SQL and the
  `--store-dsn` rekey persistence path were reviewed by reading and left to the
  CI `postgres` job (which lists `tests.test_job_fence`).
- **Native `cryptography` backend.** Package absent; 2 parity tests skipped. CI
  installs `cryptography==44.0.0` and runs them; not run here.
- **Rootless podman / gVisor.** Binaries absent; builders and fail-closed paths
  tested only. Seccomp profile install/exec passed; blocked-syscall behavior not
  adversarially profiled.
- **Docker builds, Compose smoke, kind/Kubernetes, Playwright browser E2E,
  GitHub Actions workflows, release signing secret in Actions, live
  OpenAI/Anthropic/GitHub/Neo4j adapters.** Not run here; static or loopback-fake
  checks only.
- **Console `npm ci`/typecheck/test/build.** `console/node_modules` absent.
- **Clean release build on a committed checkout.** Local release tests use
  temporary git repos / `--allow-dirty`; Wave 2 changes are still uncommitted.

## 5. Verdict

**NO FURTHER REQUIRED CHANGES**

All round-2 Medium and Low findings in this lens are resolved. L1–L4 are optional
low notes; L1/L2 (tracker update and corrected fix-record row) are closure steps
for the orchestrator, not code defects. Wave 2 still carries the recorded V2-06 cap
for Docker/Kind/Playwright/Actions and real-host drills.
