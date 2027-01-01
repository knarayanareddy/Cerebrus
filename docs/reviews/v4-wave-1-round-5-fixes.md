# V4 Wave 1 — Round 5 Review and Fix Record

Date: 2027-01-01. Branch: `freebuff/186f5358ba4d2835c4843a04`.
Review scope head: `f9952df7` (code unchanged since CI-tested `aa3e2e96`;
later commits were docs updates and temporary-file cleanup).
Fix code head: `3cf0b041` (remote tree at `cbe1b8d4`).
Fix review verdicts: all three round-5 critics returned `CHANGES REQUIRED` on
`f9952df7`; every Blocker/High/Medium finding is fixed below. Low findings
were also addressed where they were concrete cleanup/test gaps. No
production-ready, parity or "better than all four" claim is made.

## Round-5 critics

- Security Architecture: `docs/reviews/v4-wave-1-round-5-security.md`
  (Medium V4R5-S-1; Low V4R5-S-2, V4R5-S-3).
- Correctness & Assurance: `docs/reviews/v4-wave-1-round-5-assurance.md`
  (Medium R5A-1; Low R5A-2, R5A-3).
- Product & Provenance: `docs/reviews/v4-wave-1-round-5-product.md`
  (Medium V4R5-P-1 through V4R5-P-4; Low V4R5-P-5, V4R5-P-6).

## Fixes

### V4R5-S-1 / R5A-1 (Medium; also V4R5-P-3) — bounded gVisor guest limits when cgroups are ignored

- **Problem:** gVisor runs with `--runtime-flag ignore-cgroups` because rootless
  cgroups are unavailable in CI, so host cgroup memory/CPU/PID limits are not
  enforced. The previous wrapper set per-process `RLIMIT_AS`/`RLIMIT_CPU`
  without bounding the number of guest processes, allowing the aggregate
  budget to exceed `max_memory_mb`; the real test did not exercise fork/process
  exhaustion or multiple children.
- **Code fix (`aegis/sandbox.py`):**
  - `_gvisor_rlimit_argv` now derives `effective_pids = max(1, min(max_pids,
    GVISOR_MAX_GUEST_PROCESSES=4, max_memory_mb // GVISOR_MIN_GUEST_MEMORY_MB=48))`.
  - Each guest process receives `RLIMIT_AS = max_memory_mb // effective_pids`
    (sum of guest address-space limits <= `max_memory_mb`), `RLIMIT_NPROC =
    effective_pids` (guest process count <= 4 and <= `max_pids`), per-process
    `RLIMIT_CPU = max_cpu_seconds`, and `RLIMIT_FSIZE = 16 MiB`; the external
    wall-clock timeout still kills the container. Aggregate guest CPU is bounded
    by `effective_pids * max_cpu_seconds`.
  - Documented residual scope: the gVisor Sentry host overhead is outside
    these guest rlimits; rootless Podman continues to enforce aggregate cgroup
    memory/CPU/PID limits.
- **Real container tests (`tests/test_sandbox_adversarial.py`):** the shared
  real test now forks up to 32 children and asserts fork failure is observed
  for both rootless Podman and gVisor; gVisor additionally runs a multiple-child
  80 MiB allocation check and asserts the process cap stops further forks while
  total requested guest memory stays within the configured 512 MiB budget.
  `tests/test_sandbox.py` unit-tests the aggregate limit arithmetic.
- **Docs:** `README.md`, `deploy/security/README.md`, `docs/THREAT_MODEL.md`,
  `docs/EVALUATION.md` and `docs/ROADMAP_V4.md` now state exactly which limits
  are cgroup, per-process rlimit, process-cap or wall-clock timeout, and do not
  claim aggregate gVisor memory/CPU or fork exhaustion beyond what the real
  tests exercise.

### V4R5-P-1 (Medium) — stale V4-04 fresh-DB/CI status

- `docs/ROADMAP_V4.md` and `docs/EXPERTS_V4.md` now record that CI run
  `53204128134` passed the PostgreSQL job (101 tests OK, including
  `tests/test_pgstore.py::test_fresh_schema_applies_versioned_migrations_and_audit_guard`),
  while local VM PG tests remain skipped/unverified locally and V4-04 remains
  open for the remaining Wave 2 acceptance work. The "CI not rerun" and
  "fresh-DB/CI verification pending" active claims are removed.

### V4R5-P-2 (Medium) — stale "known V4-02 defect" wording

- `docs/EVALUATION.md` now states the implemented V4-02 contract: a static-only
  verify self-match is `CORROBORATED`/`RULE_RECONFIRMED` in `TRIAGE`, not
  `VALIDATED`/`REPRODUCED` or dynamic proof; only independent dynamic or taint
  evidence validates.

### V4R5-P-4 (Medium) — provenance command pointed at the old branch

- `README.md` and `docs/PROVENANCE.md` now point to the current V4 branch
  `refs/heads/freebuff/186f5358ba4d2835c4843a04`; `docs/PROVENANCE.md` labels
  `freebuff/production-roadmap` as the historical Wave 2 base branch, not the
  current head.

### Low findings addressed

- **V4R5-S-2:** added `test_container_seccomp_profile_blocks_escape_and_namespace_clone`
  in `tests/test_sandbox.py` asserting blocked syscall names/errno, `clone3`
  ENOSYS (`errnoRet` 38) and one masked-eq `clone` rule per namespace flag.
- **V4R5-S-3 / R5A-2:** `run_rootless_sandboxed` now prepares the work copy
  and seccomp profile inside a single `try/finally`, removes the profile
  directory on copy/preparation failures, and only cleans up a container after
  a run was attempted. Added `test_rootless_profile_and_work_copy_cleanup_on_copy_failure`.
- **R5A-3:** updated the `aegis/sandbox.py` module docstring and rootless
  backend section comment to describe the real local unshare tests and CI
  Podman/gVisor evidence without claiming local container execution.
- **V4R5-P-5:** README's CI snapshot row now separates V4 run `53204128134`
  (code head `3cf0b041`) from the historical Wave 2 snapshot `53143927342`.
- **V4R5-P-6:** this fix record.

## Checks and evidence

Local checks on the fixed tree (this VM has no Podman, runsc, Docker daemon or
Kubernetes cluster):

- `python3 -m unittest tests.test_sandbox tests.test_sandbox_adversarial tests.test_v4_runtime_hardening`
  -> `Ran 58 tests in 8.822s`, `OK (skipped=2)` (the two real rootless
  container tests skip without the CI flag/runtime).

CI evidence:

- **Run `53204128134`** on code head `3cf0b041` (remote `cbe1b8d4`), all 12
  jobs `success` (2027-01-01):
  - Python tests: `Ran 1249 tests in 173.065s`, `OK (skipped=17)`.
  - `sandbox-adversarial` preflight/adversarial: `Ran 64 tests in 4.785s`,
    `OK (skipped=2)`.
  - Real rootless Podman: `Ran 1 test in 20.354s`, `OK` (includes the fork/
    process-count failure check).
  - Real gVisor: `Ran 1 test in 12.404s`, `OK` (includes fork/process-count
    and multi-child memory-budget checks). gVisor tarball SHA-512 check:
    `gvisor-x86_64.tar.bz2: OK`.
  - PostgreSQL job: `Ran 101 tests in 1.872s`, `OK` (includes the fresh-schema
    versioned-migration test).
- **Earlier run `53199565577`** on `aa3e2e96`, all 12 jobs `success`: Python
  `Ran 1246 tests in 171.710s`, `OK (skipped=17)`; sandbox preflight 61 tests
  OK (2 skipped); real Podman 1 test OK (18.775s); real gVisor 1 test OK
  (9.625s); PostgreSQL 101 tests OK. It established the V4-03 CI gate before
  the round-5 fork tests.

## Not verified

- Real Podman/gVisor execution was not run locally in this VM; all container
  conclusions are from the CI runs above and code/test inspection.
- gVisor Sentry host memory overhead is outside guest rlimits; cgroup
  aggregate enforcement for gVisor was not available in rootless CI.
- Host AppArmor/SELinux enforcement, Docker/K8s live execution and live external
  providers were not run here; CI image/Compose/Kind jobs passed in run
  `53204128134`.
- No production-ready or parity claim is made while V4-04 and Waves 2-5 remain
  open.
