# V4 Wave 1 — Round 4 Product & Provenance Review

Date: 2027-01-01. Reviewer: fresh independent Product & Provenance critic (did
not implement or fix V4 code or docs). Scope: local HEAD
`b29aa634` (clean at review start, plus unrelated untracked sibling round-4
review files) on branch `freebuff/186f5358ba4d2835c4843a04` over base
`3ae4344a`; reviewed the full V4 Wave 1 diff `3ae4344a..b29aa634`, including
`docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`, `docs/ARCHITECTURE_V4_ADDENDUM.md`,
`README.md`, `docs/{THREAT_MODEL,EVALUATION,PROVENANCE,RELEASE,OPERATIONS,UPSTREAM_MAPPING}.md`,
`deploy/README.md`, `deploy/security/README.md`, `.github/workflows/ci.yml`,
`deploy/k8s/**`, `deploy/docker/worker.Dockerfile`,
`tests/test_v4_runtime_hardening.py` and `tests/test_sandbox_adversarial.py`.

Checks run by this reviewer:

- `git diff --stat 3ae4344a..b29aa634` — 57 files changed, 4526 insertions,
  235 deletions.
- `python3 -m unittest tests.test_release_artifacts tests.test_v4_runtime_hardening`
  -> `Ran 48 tests in 21.450s`, `OK`.
- Grep checks for stale claims (`R0/R1 in-process`, `library-only`, `not wired`,
  `rootless`, `AppArmor`, `SELinux`, `production ready`, `better than all four`,
  `parity`) and for ownership of changed files in `docs/EXPERTS_V4.md`.
- `git diff --name-only 3ae4344a..b29aa634 | while read f; do ...` ownership
  coverage cross-check.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Three-ZIP coverage and deduplication | 9/10 | Review A `STR/DEF/IMP`, Review B issues/improvements and Review C risks/phases remain mapped to `V4-01..V4-13`; V4-03 traceability still maps A `DEF-03/DEF-05` + `IMP-01/IMP-07`, B weak-isolation/crypto + improvements 3–4, and C crypto/isolation + Phase 2. ZIP source files were not available in this review environment (see §3). |
| Ordering-conflict resolution | 9/10 | Truth/proof and security foundations stay ahead of capability; data/live verification follows; benchmark remains last with explicit rationale. |
| Current-file and acceptance-check mapping | 8/10 | V4-03 file list now includes `.github/workflows/ci.yml`, `deploy/security/README.md` and `tests/test_sandbox_adversarial.py`; acceptance checks match the local/CI split. |
| Docs truth and provenance | 6/10 | Top-level README, ROADMAP, THREAT_MODEL, EVALUATION and `deploy/security/README.md` now describe V4-03 backends, local adversarial evidence and CI-gated container checks honestly, and no production/parity/better-than-four claim exists. However the README "Verification status (read this first)" table still contains stale statements that adversarial seccomp blocking is not verified locally, contradicting the new local tests and the current-status table. |
| Expert panel and review-loop setup | 6/10 | Round-3 P-1 rows for `report.py`, `retest.py`, `remediation.py`, `run_benchmark.py`, `local_lab.json` are present, and `deploy/security/**` + adversarial tests are covered by Runtime & Crypto. But Wave 1 changes to `.github/workflows/ci.yml` (`sandbox-adversarial` job) have no Wave 1 writer/handoff row because `.github/workflows/**` is assigned to Data & Live Verification (Wave 2); `docs/THREAT_MODEL.md`, `deploy/README.md` and `tests/test_truncation_visibility.py` are changed in the V4 diff but absent from any owner/handoff row. This repeats the one-writer defect class from round 3. |
| Round-3 fix honesty | 8/10 | Round-3 High/Medium/Low fixes are recorded accurately; `v4-wave-1-round-2-fixes.md` no longer has stray tool markup, the five ownership rows were added, and local adversarial evidence is reported. The round-3 fix record keeps its historical open-cap wording, which is acceptable as a dated record. |
| V4-03 closure honesty | 8/10 | `deploy/security/README.md` states the AppArmor/SELinux scope decision with owner Runtime & Crypto, residual risk and CI gate. Local unshare+seccomp adversarial tests are reported as passing; rootless Podman/gVisor/Docker/K8s live runs and the new CI workflow are correctly labeled unverified in this VM. `deploy/security/README.md` line 24 uses present tense "CI runs" for a workflow that has not run yet, but its verification section qualifies this. |
| Delivered change-set honesty | 8/10 | No production-ready or "better than all four" claim is made; V4-04/Waves 2–5 remain open; Wave 1 awaits this round. |

## 2. Findings

### V4R4-P-1 — Medium — Expert ownership still misses Wave 1 writers/handoff rows for new V4-03 files

- **Where:** `docs/EXPERTS_V4.md:35-36` (owner rows), `docs/EXPERTS_V4.md:47-56`
  (§2a handoff table); changed file list from
  `git diff --name-only 3ae4344a..b29aa634`.
- **Evidence:**
  - `.github/workflows/ci.yml` was changed in Wave 1 by `b29aa634` to add the
    `sandbox-adversarial` job and related steps. The owner table assigns
    `.github/workflows/**` only to **Data & Live Verification** (V4-04/V4-05,
    Wave 2), and §2a has no handoff row for workflows. A Wave 2 expert could
    overwrite the new safety job without a recorded handoff.
  - `docs/THREAT_MODEL.md`, `deploy/README.md` and
    `tests/test_truncation_visibility.py` are changed in the V4 diff but do not
    appear in any owner row or §2a handoff row (the shared-file list at
    `docs/EXPERTS_V4.md:18-24` does not include them).
  - The round-3 P-1 acceptance check was: every changed file has an owner or
    handoff row; this new commit adds a Wave 1 workflow change and several
    missing doc/test files.
- **Why it matters:** The panel's one-writer-per-file rule cannot be enforced
  when Wave 1 edits files owned only by later waves or by no named expert. This
  is the same safety defect class as round-2 P-2 and round-3 P-1, and it matters
  most for the new CI security gate (`sandbox-adversarial`) that the V4-03
  closure depends on.
- **Required fix:** Add explicit §2a rows (and clarify §2 owner wording where
  needed):
  - `.github/workflows/ci.yml`: Wave 1 writer Runtime & Crypto (V4-03
    `sandbox-adversarial` job only) / Data & Live Verification (Wave 2 CI
    evidence work) only via orchestrator; keep pinned-action/security checks.
  - Add Wave 1 ownership/handoff for `docs/THREAT_MODEL.md` (for example Truth &
    Claims with Runtime & Crypto handoff for sandbox rows), `deploy/README.md`
    (Runtime & Crypto V4-03 deployment security link), and
    `tests/test_truncation_visibility.py` (Truth & Claims or Verification
    Semantics, whichever owns the V4-01/02 wording test).
- **Acceptance check:** `grep -n` on `docs/EXPERTS_V4.md` shows each of
  `.github/workflows/ci.yml`, `docs/THREAT_MODEL.md`, `deploy/README.md`,
  `tests/test_truncation_visibility.py`, `deploy/security/README.md` and
  `tests/test_sandbox_adversarial.py` in an owner row and/or §2a handoff row;
  no file changed from `3ae4344a..HEAD` is absent from both. The one-writer
  rule for the `sandbox-adversarial` job is explicit.

### V4R4-P-2 — Medium — README "read this first" table still says adversarial seccomp blocking is not verified locally

- **Where:** `README.md:63` ("Crypto, evidence labels, port/method scope
  (V2-04)" row: "**Not verified locally:** rootless podman/gVisor and
  adversarial seccomp syscall blocking") and `README.md:65` ("OS sandbox ...
  blocked-syscall behavior not adversarially profiled"). Also `README.md:35`
  says "a full-suite rerun on the consolidated V4 tree is pending".
- **Evidence:** `tests/test_sandbox_adversarial.py` now runs real
  `AdversarialSandboxTests` on this Linux VM; the review checks and the V4-03
  fix record report blocked-syscall, escape/secret, DNS/network,
  fork/memory/disk and cleanup tests passing. `README.md:38` and `README.md:276`
  already state "Local Linux real-unshare preflight and adversarial tests ...
  pass." The verification table directly contradicts those current rows. The
  full-suite note also omits the reported `f0e62634` full suite result
  (`1222 tests OK, 15 skipped`, recorded in `docs/EXPERTS_V4.md:115`). The
  `b29aa634` full-suite rerun was still in progress at review time and must be
  recorded separately once it finishes.
- **Why it matters:** V4-01's purpose is truthful claims and one capability
  status across docs. A reader using the "read this first" verification table
  is told that the new adversarial seccomp evidence does not exist, while the
  current-status table says it does. Conservative wording is safer than an
  overclaim, but the contradiction still breaks provenance and makes the
  V4-03 acceptance evidence harder to audit.
- **Required fix:** Update the V2-04 and OS sandbox rows to distinguish:
  - verified locally on this Linux VM on 2027-01-01:
    `tests.test_sandbox_adversarial` real unshare+seccomp adversarial tests
    (blocked syscalls, escape/secret reads, network/DNS, fork/memory/disk,
    crash/timeout cleanup);
  - still unverified locally: rootless Podman/gVisor container execution,
    Docker image builds, Kubernetes execution and native `cryptography`
    runtime/parity.
  Update `README.md:35` to record the `f0e62634` full suite
  (`Ran 1222 tests`, `OK (skipped=15)`) and state the `b29aa634` full-suite
  result only after that run actually completes.
- **Acceptance check:** No active line in `README.md` says adversarial seccomp
  blocking was not profiled or not verified locally once the local test exists;
  README full-suite wording matches `/tmp/full_*.log`/review records and never
  claims a run that has not finished.

### V4R4-P-3 — Low — Deployment security doc says "CI runs" for a workflow not executed yet

- **Where:** `deploy/security/README.md:24-27` ("CI runs real Linux
  unshare+seccomp preflight and adversarial tests ... plus real rootless Podman
  and gVisor container checks.") versus `deploy/security/README.md:51-54`
  ("live results are unverified until CI runs").
- **Evidence:** The `sandbox-adversarial` job exists in
  `.github/workflows/ci.yml`, and the review prompt/EXPERTS tracker state no CI
  run exists for `b29aa634`; the file itself later qualifies container results
  as unverified until CI runs. The first bullet can still read as a claim of
  completed CI evidence.
- **Why it matters:** Low; the following verification section is honest, but
  consistent wording avoids a reader treating a job definition as passed
  evidence.
- **Required fix (optional Low):** Change the bullet to "CI job
  `sandbox-adversarial` is defined to run ... when the workflow executes; not
  yet run locally" and keep "live results unverified until CI runs."
- **Acceptance check:** Wording distinguishes workflow definition from executed
  CI evidence.

## 3. What was NOT verified

- The three ZIP dashboards were **not available** in this reviewer
  environment (`/tmp/zips` was absent), so source-to-roadmap traceability was
  checked only against `docs/ROADMAP_V4.md` and prior review records, not by
  re-opening the ZIP files.
- Full Python suite on `b29aa634` was not run by this reviewer (the parent's
  rerun was in progress); the reported `f0e62634` full suite
  (`1222 tests OK, 15 skipped`) and `/tmp/full_f0e62634.log` were treated as
  reported evidence, not independently rerun here. Only
  `tests.test_release_artifacts tests.test_v4_runtime_hardening`
  (48 tests, OK) ran in this review.
- Real rootless Podman, gVisor `runsc`, Docker image builds, Compose/Kind/K8s
  execution, GitHub Actions `sandbox-adversarial` workflow execution, live
  PostgreSQL, native `cryptography` runtime/parity, external providers and
  comparative XBOW/OWASP/reference benchmarks were not run here.
- AppArmor/SELinux enforcing-mode host behavior was not run here; the repo
  documents an explicit scope decision with owner and CI gate rather than
  claiming host-MAC enforcement.

## 4. Verdict

CHANGES REQUIRED
