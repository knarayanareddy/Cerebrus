# V4 Wave 1 — Round 5 Correctness & Assurance Review

Date: 2027-01-01. Reviewer: fresh independent Correctness & Assurance critic (did
not implement or fix V4 code). Scope: current HEAD `f9952df7` on branch
`freebuff/186f5358ba4d2835c4843a04` (code unchanged since CI-tested
`aa3e2e96`; docs-only commits and temporary-file cleanup after), focusing on
the round-5 container seccomp profile and gVisor rlimit changes, real container
tests, CI workflow, cleanup and honest claims.

Checks run by this reviewer:

- `python3 -m unittest tests.test_sandbox tests.test_sandbox_adversarial tests.test_v4_runtime_hardening`
  -> `Ran 55 tests in 8.575s`, `OK (skipped=2)` (the two real rootless container
  tests skip without the CI flag/runtime; this VM has no Podman/runsc).
- Inspected `/tmp/fullci` logs for CI run `53199565577` on `aa3e2e96`:
  - Python tests: `Ran 1246 tests in 171.710s`, `OK (skipped=17)`.
  - `Linux sandbox adversarial` real rootless Podman step:
    `Ran 1 test in 18.775s`, `OK`.
  - `Linux sandbox adversarial` real gVisor step:
    `Ran 1 test in 9.625s`, `OK`.
  - Sandbox preflight step: `Ran 61 tests in 5.481s`, `OK (skipped=2)`.
- Read `aegis/sandbox.py`, `tests/test_sandbox_adversarial.py`,
  `tests/test_sandbox.py`, `.github/workflows/ci.yml`, `README.md`,
  `docs/THREAT_MODEL.md`, `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md` and
  `deploy/security/README.md`.
- Checked gVisor `--ignore-cgroups` and cgroup memory-limit documentation:
  gVisor relies on the host cgroup for aggregate sandbox memory limiting, and
  `--ignore-cgroups` disables that cgroup enforcement.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Explicit container seccomp profile | 8/10 | The OCI `aegis-seccomp-v1` profile is generated with the blocked escape syscalls, `clone3` ENOSYS and masked `clone` namespace-flag denial. Real Podman and gVisor CI tests prove `mount`, `unshare`, `ptrace` and `sethostname` are denied and `Seccomp: 2` is active. |
| gVisor resource limits | 6/10 | Single-process `RLIMIT_AS` memory failure, disk-fill failure, crash and timeout pass in real gVisor CI. However `--ignore-cgroups` disables aggregate memory and CPU cgroup limits; the wrapper's `RLIMIT_AS`/`RLIMIT_CPU` are per-process, so child processes can exceed the configured sandbox total. |
| Fail-closed startup and cleanup | 8/10 | Probe requires `Seccomp: 2` plus mount denial; missing runtime/image fails closed; unique container names, `podman rm -f --ignore` cleanup and post-run container/work-dir absence are exercised. A temp profile directory can leak if the pre-run work copy fails. |
| Real container test coverage | 7/10 | Real Podman/gVisor tests cover secret/escape reads, blocked syscalls, network/DNS, single-process memory, disk fill, crash, timeout and cleanup. Multi-process/fork memory or CPU exhaustion and PIDs limits are not tested in the real container test. |
| CI evidence and docs truth | 7/10 | CI run `53199565577` on `aa3e2e96` really passed all jobs including the real container checks, and active docs record the run. A source module docstring still says the seccomp profile was not adversarially profiled here; limit wording does not distinguish per-process gVisor limits from aggregate limits. |

## 2. Findings

### R5A-1 — Medium — gVisor `--ignore-cgroups` drops aggregate memory/CPU limits; per-process RLIMIT wrapper does not bound a multi-process child

- **Where:** `aegis/sandbox.py:1409` (`--runtime-flag ignore-cgroups`),
  `aegis/sandbox.py:1418-1419` (`--memory`, `--cpus` passed to Podman),
  `aegis/sandbox.py:1444-1470` (`_gvisor_rlimit_argv` sets `RLIMIT_AS` and
  `RLIMIT_CPU` in the wrapped process),
  `aegis/sandbox.py:1518-1529` (wrapper applied to the container entry command),
  `tests/test_sandbox_adversarial.py:652-665` (single-process memory test),
  `deploy/security/README.md:21-26` and `README.md:276` (claim CPU/PID/memory
  limits and describe the gVisor wrapper).
- **Evidence:** For `rootless-gvisor`, `build_rootless_command` always passes
  `--runtime-flag ignore-cgroups` before the container starts. gVisor relies on
  the host cgroup for sandbox-wide memory/CPU enforcement; with
  `--ignore-cgroups`, the Podman `--memory` and `--cpus` values are not
  enforced. The wrapper fixes the earlier single-process failure by setting
  `RLIMIT_AS` and `RLIMIT_CPU`, but POSIX rlimits apply per process. A child can
  fork up to the `RLIMIT_NPROC` bound (64 by default) and each process can
  allocate approximately `max_memory_mb` (256 MiB by default), so aggregate
  allocation can reach roughly 16 GiB instead of the configured 256 MiB.
  Similarly, each child gets its own `max_cpu_seconds` CPU allowance, and only
  the external wall-clock timeout bounds total runtime. The real CI test only
  attempts one 512 MiB allocation in one process
  (`tests/test_sandbox_adversarial.py:653-655`) and does not fork children to
  test aggregate memory or CPU. The unshare fork test
  (`tests/test_sandbox_adversarial.py:197-210`) exercises the unshare backend,
  not gVisor.
- **Why it matters:** The V4-03 acceptance checks call for bounded fork/memory
  exhaustion and the docs describe gVisor container limits, but untrusted code
  in the gVisor backend can still use host memory well beyond
  `max_memory_mb` and consume multi-core CPU across children. That is a
  resource-exhaustion/DoS gap in the production-selectable gVisor path, hidden
  by a single-process test.
- **Required fix:** Do not unconditionally disable cgroups for production
  gVisor. Either require and use a working delegated cgroup/systemd scope (and
  fail closed when production gVisor cannot enforce aggregate limits), or
  enforce an aggregate memory/CPU bound by another reliable mechanism. If a
  genuinely weaker gVisor limit is retained for CI/hosts without cgroups, state
  that clearly in `deploy/security/README.md`, `README.md`,
  `docs/THREAT_MODEL.md` and the result label/API, and do not claim aggregate
  memory/CPU bounding. Add a real rootless-gvisor test that forks children
  (within the process limit) and proves total memory/CPU stays bounded or the
  run is killed, and add a PIDs/fork test for the container backend.
- **Acceptance check:** Real gVisor CI proves a multi-process memory/fork
  attempt cannot exceed the sandbox memory/CPU budget (or the production
  backend fails closed when it cannot enforce it); docs accurately describe the
  enforced limit semantics; single-process and multi-process real tests pass.

### R5A-2 — Low — Seccomp profile temp directory leaks if the work-copy preparation fails

- **Where:** `aegis/sandbox.py:1512-1516` (`profile_dir` is created before
  `_prepare_container_work_copy`), with the `try/finally` cleanup starting at
  `aegis/sandbox.py:1520-1556`.
- **Evidence:** `profile_dir = Path(tempfile.mkdtemp(prefix="aegis-seccomp-"))`
  and the profile file are created before the work copy is prepared. If
  `_prepare_container_work_copy(cwd)` raises (for example an unreadable file or
  copy failure), control never reaches the `try/finally`, so `profile_dir` is
  left in `/tmp`. The source-copy limits themselves are tested, but this error
  path is not.
- **Why it matters:** Repeated failing requests can accumulate small root-owned
  temp directories in the worker. Low impact, but an avoidable cleanup leak in
  a fail-closed path.
- **Required fix (optional Low):** Move the profile directory creation inside
  the try block or wrap profile preparation and work-copy preparation in one
  try/finally; add a unit test that forces `_prepare_container_work_copy` to
  raise and asserts the profile temp directory is removed.

### R5A-3 — Low — Sandbox module docstring still says seccomp was not adversarially profiled and container execution is only CI-gated

- **Where:** `aegis/sandbox.py:24-31` and `aegis/sandbox.py:1344`.
- **Evidence:** The module docstring says "The profile was not adversarially
  profiled here; only profile installation and normal command execution inside
  the unshare sandbox were exercised in this VM." This contradicts the local
  real-unshare adversarial tests (blocked syscalls, escape/secret reads,
  DNS/network, fork/memory/disk exhaustion, cleanup) and the CI run
  `53199565577` logs for real Podman/gVisor. Line 1344 still labels the
  rootless backend "not verified in this VM" (the CI evidence is external, but
  the surrounding comments/docstrings should distinguish local VM from CI).
- **Why it matters:** Stale source documentation contradicts the verified
  evidence recorded in active docs, weakening provenance/audit accuracy.
- **Required fix (optional Low):** Update the module docstring and backend
  section comment to describe the real local unshare tests and the CI Podman/
  gVisor evidence accurately (and keep the local-VM absence clear).

## 3. What was NOT verified

- Real rootless Podman and gVisor execution locally: this VM has no Podman,
  `runsc`, Docker daemon or Kubernetes cluster. Real container conclusions are
  from the recorded CI run `53199565577` logs on `aa3e2e96` and code inspection,
  not a local live run.
- Multi-process memory/CPU behavior under gVisor was not executed (and is the
  substance of R5A-1); no gVisor warning/cgroup output is available locally.
- Docker image builds, Compose and Kind/Cluster execution were not rerun by this
  reviewer; CI run `53199565577` reports those jobs passed.
- Live LLM/GitHub/Neo4j/PostgreSQL/native-crypto parity tests were not run by
  this reviewer; only the targeted sandbox unit/adversarial tests above were
  rerun locally.
- Host AppArmor/SELinux enforcement was not tested; it remains the documented
  scope decision.

## 4. Verdict

CHANGES REQUIRED
