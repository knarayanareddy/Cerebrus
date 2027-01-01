# V4 Wave 1 — Round 5 Product & Provenance Review

Date: 2027-01-01. Reviewer: fresh independent Product & Provenance critic (did
not implement or fix V4 code or docs). Scope: current HEAD `f9952df7` on branch
`freebuff/186f5358ba4d2835c4843a04` (code unchanged since CI-tested
`aa3e2e96`; later commits are docs updates and temporary-file cleanup) over
base `3ae4344a`; reviewed the round-5 docs updates and active claim sources:
`README.md`, `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`, `docs/THREAT_MODEL.md`,
`docs/EVALUATION.md`, `deploy/security/README.md`, `deploy/README.md`, and
`docs/reviews/v4-wave-1-round-4-fixes.md`.

Checks run by this reviewer:

- `git log --oneline -5` and `git ls-remote --heads` on the remote: HEAD
  `f9952df7`; `refs/heads/freebuff/186f5358ba4d2835c4843a04` matches that
  commit; `refs/heads/freebuff/production-roadmap` points at old
  `bfa15d9fc38010e0376fd98864a9f1c64927a22b`.
- Inspected extracted CI logs for run `53199565577` (head `aa3e2e96`, all 12
  jobs `success`): Python tests `Ran 1246 tests in 171.710s`, `OK
  (skipped=17)`; `sandbox-adversarial` preflight `Ran 61 tests in 5.481s`,
  `OK (skipped=2)`; real rootless Podman `Ran 1 test in 18.775s`, `OK`; real
  gVisor `Ran 1 test in 9.625s`, `OK`; PostgreSQL job `Ran 101 tests in
  1.431s`, `OK`.
- Checked `tests/test_pgstore.py:105` (`test_fresh_schema_applies_versioned_migrations_and_audit_guard`)
  is part of `tests.test_pgstore`, which the passing PostgreSQL CI job ran.
- Grep checks for stale claims (`runtime-default`, `has not run`, `defined to
  run`, `unverified until CI`, `cap open pending`, `known V4-02 defect`,
  `CI not rerun`, `verification pending`, `production ready`, `better than all
  four`, `parity`) across the active docs above.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| V4-03 evidence and active seccomp/CI wording | 8/10 | Active README, ROADMAP, EXPERTS, THREAT_MODEL, EVALUATION and deploy/security docs now record the explicit OCI `aegis-seccomp-v1` profile, gVisor `--ignore-cgroups` + guest rlimit wrapper, gVisor sidecar install, and CI run `53199565577` on `aa3e2e96`; stale runtime-default/unrun-CI claims are removed from active docs (historical round-4 record carries a clear supersession note). |
| CI/fresh-DB provenance status | 5/10 | `docs/ROADMAP_V4.md:693-695` and `docs/EXPERTS_V4.md:122` still say fresh-DB/CI verification is pending and "CI not rerun", contradicting passing CI run `53199565577` (PostgreSQL job 101 tests OK, including `test_fresh_schema_applies_versioned_migrations_and_audit_guard`). |
| V4-02 proof wording | 6/10 | `docs/EVALUATION.md:24` still calls the static self-match a "known V4-02 defect" although V4-02 is recorded as implemented/fixed across README and ROADMAP. |
| Claim precision on gVisor limits | 6/10 | `deploy/security/README.md:21-26`, `README.md:38,276` and `docs/THREAT_MODEL.md:55` describe container memory/CPU/PID limits and gVisor guest rlimits without stating that `--ignore-cgroups` disables aggregate cgroup limits and the wrapper's `RLIMIT_AS`/`RLIMIT_CPU` are per-process only (matches round-5 Security/Assurance findings). |
| Provenance verification instructions | 6/10 | `README.md:37` and `docs/PROVENANCE.md:42` tell a reader to find the branch's current head with `refs/heads/freebuff/production-roadmap`, which returns old `bfa15d9f`, not the current work branch/head `f9952df7`. |
| Ownership and one-writer rows | 9/10 | Round-4 ownership/handoff rows cover `.github/workflows/ci.yml`, `docs/THREAT_MODEL.md`, `deploy/README.md`, `tests/test_truncation_visibility.py`, `deploy/security/**`, and the sandbox tests; `README.md`, `docs/EVALUATION.md`, `docs/ROADMAP_V4.md` and `docs/EXPERTS_V4.md` have owner/orchestrator rows. |
| No production/parity overclaim | 9/10 | No production-ready, parity, or "better than all four" claim found; V4-04/Wave 2 and Waves 3-5 remain open and V4-13 benchmark has not run. |

## 2. Findings

### V4R5-P-1 — Medium — V4-04 roadmap/tracker still say fresh-DB/CI verification is pending although CI passed

- **Where:** `docs/ROADMAP_V4.md:693-695` ("V4-04 strict versioned migration
  discovery and a fresh-PostgreSQL test are added; fresh-DB/CI verification is
  pending (PG tests skipped in this VM)"), `docs/EXPERTS_V4.md:122` ("fresh-DB/CI
  verification pending; skipped locally ... CI not rerun for this local tree").
- **Evidence:** CI run `53199565577` on `aa3e2e96` passed all 12 jobs, including
  the `PostgreSQL tests` job: its log runs
  `python3 -m unittest tests.test_pgstore tests.test_outbox tests.test_memory
  tests.test_job_fence` and reports `Ran 101 tests in 1.431s`, `OK`.
  `tests/test_pgstore.py:105` defines
  `test_fresh_schema_applies_versioned_migrations_and_audit_guard`, and
  `tests.test_pgstore` is in that CI command. The local VM still skips
  PostgreSQL tests without `psycopg`/server, but the active roadmap and panel
  tracker say "CI not rerun" and "pending" without recording the passing CI
  result.
- **Why it matters:** V4-01 requires truthful, single-status provenance across
  docs; the Wave 2 tracker understates completed CI evidence and contradicts the
  README/CI record. A reader cannot tell whether the fresh-schema migration test
  has evidence.
- **Required fix:** Update `docs/ROADMAP_V4.md` around lines 693-695 and
  `docs/EXPERTS_V4.md:122` to record that CI run `53199565577` on `aa3e2e96`
  passed the PostgreSQL job (101 tests OK, including the fresh-schema test),
  while local VM PostgreSQL tests remain skipped/unverified locally; keep V4-04
  status explicit (for example CI fresh-DB evidence met, but keep V4-04 open
  for any remaining Wave 2 acceptance work rather than claiming the whole wave
  closed).
- **Acceptance check:** No active line says fresh-DB/CI verification is pending
  or "CI not rerun" without recording CI run `53199565577` (PostgreSQL 101
  tests OK); local-VM skip remains accurately labeled.

### V4R5-P-2 — Medium — EVALUATION status still calls static self-match a "known V4-02 defect"

- **Where:** `docs/EVALUATION.md:24` ("Static-only verify self-match is a known
  V4-02 defect, not dynamic proof.").
- **Evidence:** `README.md:36` records V4-02 behavior as implemented: a second
  static `code.scan` self-match is `CORROBORATED`/`RULE_RECONFIRMED`, never
  `VALIDATED`/`REPRODUCED`; `docs/ROADMAP_V4.md:679-684` says V4-02 is
  implemented with that contract; `docs/reviews/v4-wave-1-round-4-fixes.md` and
  the round-4 fix records treat V4-02 as fixed. Calling it a "known V4-02
  defect" in the active status table is stale and contradicts the implemented
  contract.
- **Why it matters:** The V4-01/claims-one-status rule requires the evaluation
  status table to match the verified V4-02 behavior; leaving "defect" in the
  active summary reads as an open proof-soundness bug.
- **Required fix:** Replace the sentence in `docs/EVALUATION.md:24` with the
  implemented V4-02 contract (static-only self-match is corroborated/
  rule-reconfirmed, not validated/dynamic proof; only independent dynamic or
  taint evidence validates) and keep the browser-execution-oracle limitation.
- **Acceptance check:** No active doc calls static self-match a known V4-02
  defect; README, ROADMAP and EVALUATION state the same V4-02 behavior.

### V4R5-P-3 — Medium — Docs claim container resource limits / tested exhaustion without disclosing gVisor's per-process-only enforcement

- **Where:** `deploy/security/README.md:21-26` ("read-only rootfs, no network,
  dropped capabilities, CPU-time/PID/memory/file-size limits ... gVisor adds
  `--runtime-flag ignore-cgroups` and a guest wrapper for
  RLIMIT_AS/CPU/NPROC/FSIZE because cgroup limits are ignored"),
  `README.md:38` and `README.md:276` (container limits + gVisor wrapper +
  adversarial fork/memory/disk tests), `docs/THREAT_MODEL.md:55` (container
  mitigation and real-unshare adversarial list).
- **Evidence:** `aegis/sandbox.py:1377-1439` passes
  `--runtime-flag ignore-cgroups` globally for gVisor, which drops Podman's
  cgroup `--memory`/`--cpus`/`--pids-limit`; `aegis/sandbox.py:1444-1469` sets
  RLIMIT_AS/CPU/NPROC/FSIZE in the one wrapped process. POSIX rlimits are
  per-process; up to 64 processes (default `max_pids`) can each map up to
  `max_memory_mb` (default 256 MiB), so aggregate memory/CPU is not bounded by
  the wrapper. The real gVisor CI test checks one-process 512 MiB allocation,
  disk fill, crash, timeout and cleanup, not fork/process-count or aggregate
  memory/CPU exhaustion. Round-5 Security and Assurance review findings
  (V4R5-S-1 / R5A-1) identify this same gap.
- **Why it matters:** The product/threat claims read as if container backends
  enforce aggregate memory/CPU and tested fork exhaustion; for the selectable
  gVisor backend the documented limits are partly per-process and aggregate
  risk remains. Claims must distinguish enforced bounds from residual risk.
- **Required fix:** After the code/test fix from Security/Assurance (or if
  aggregate limiting cannot be enforced, as a documented residual risk), update
  `deploy/security/README.md`, `README.md`, `docs/THREAT_MODEL.md` and the
  V4-03 roadmap/panel wording to state exactly which limits are cgroup,
  per-process rlimit or wall-clock timeout; document aggregate gVisor memory/
  CPU/fork limits (or the scoped residual risk) and only claim fork/process
  exhaustion coverage where the real container test exercises it.
- **Acceptance check:** Active docs state the gVisor `--ignore-cgroups`
  aggregate limitation (and any enforced replacement bound) consistently; no
  line implies aggregate memory/CPU or fork exhaustion is proven for gVisor
  without a matching real test.

### V4R5-P-4 — Medium — README/provenance verification command points at the old `freebuff/production-roadmap` branch head

- **Where:** `README.md:37` ("Find the branch's current head and runs with
  `git ls-remote origin refs/heads/freebuff/production-roadmap`"),
  `docs/PROVENANCE.md:42` (same command).
- **Evidence:** `git ls-remote --heads` on 2027-01-01 shows
  `refs/heads/freebuff/production-roadmap` at old
  `bfa15d9fc38010e0376fd98864a9f1c64927a22b`, while the current V4 work and CI
  run `53199565577` are on `refs/heads/freebuff/186f5358ba4d2835c4843a04`
  (HEAD `f9952df7`, code `aa3e2e96`). README's "Verified CI snapshot" row
  itself cites `aa3e2e96` and `53199565577`, so the verification command
  returns a different, older branch/head and cannot find the recorded run.
- **Why it matters:** Provenance/verification instructions should let a reader
  reproduce the recorded head/CI run; following this command checks the wrong
  branch and may make V4 evidence look absent.
- **Required fix:** Point the verification instructions at the current branch
  (or document the base branch and current feature branch separately, for
  example `git ls-remote origin refs/heads/freebuff/186f5358ba4d2835c4843a04`
  plus the appropriate Actions run URL). Do not change branch history.
- **Acceptance check:** README and `docs/PROVENANCE.md` verification commands
  resolve the recorded V4 head/run branch, or explicitly label the historical
  base branch; no command presented as "the branch's current head" returns the
  old `bfa15d9f` commit.

### V4R5-P-5 — Low — README snapshot row mixes the new V4 CI head with the historical Wave 2 "not covered" sentence

- **Where:** `README.md:37` (starts with "V4 head `aa3e2e96` passed CI run
  `53199565577`", then historical Wave 2 text says "**Later V4 commits modify
  code and are NOT covered by that CI snapshot**").
- **Evidence:** CI run `53199565577` covers V4 code head `aa3e2e96`; current
  HEAD `f9952df7` is docs/temporary-file cleanup only after `aa3e2e96`. The
  historical sentence refers to Wave 2 run `53143927342`, but placed in the
  same row it can read as saying V4 commits are not covered by any CI snapshot.
- **Required fix (optional Low):** Split the row or add one clause that V4 CI
  run `53199565577` covers code head `aa3e2e96`, later commits `72de00f8`/
  `f9952df7` are docs-only cleanup, and the "not covered" sentence refers only
  to historical Wave 2 snapshot `53143927342`.
- **Acceptance check:** Reader can distinguish Wave 2 historical CI snapshot
  from V4 run `53199565577` without contradiction.

### V4R5-P-6 — Low — Round-5 fix record not present yet

- **Where:** `docs/reviews/` currently has round-5 security and assurance
  review files but no `v4-wave-1-round-5-fixes.md`.
- **Evidence:** `AGENTS.md` review loop requires implementers to record fixes in
  a `fix-round-N`/`v4-wave-N-round-M-fixes` file; the orchestrator prompt says
  fixes will be supplied after this review.
- **Required fix (process):** After fixing the High/Medium findings above, add
  `docs/reviews/v4-wave-1-round-5-fixes.md` with each finding, fix, files,
  checks run and CI evidence (run `53199565577` on `aa3e2e96`; any post-fix
  rerun if code changes).
- **Acceptance check:** Round-5 fix record exists and links the final review
  verdicts and CI run IDs.

## 3. What was NOT verified

- Full local Python suite on `f9952df7` was not run by this reviewer; the
  1246-test result cited is from extracted CI logs for run `53199565577` on
  code head `aa3e2e96` (the only changes after are docs and temporary-file
  cleanup). Targeted local tests were not needed for this documentation review.
- The three ZIP source dashboards were not available here; traceability was
  checked against the roadmap and review records only.
- Real Podman, gVisor, Docker image builds, Compose, Kind/Kubernetes, live
  PostgreSQL, native `cryptography`, Playwright and live provider checks were
  not run by this reviewer in this VM; CI log evidence was inspected instead.
- Security workflow `security.yml` has not been rerun on V4 head; README
  accurately states this.
- Host AppArmor/SELinux enforcing behavior was not run; only the documented
  scope decision was read.

## 4. Verdict

CHANGES REQUIRED
