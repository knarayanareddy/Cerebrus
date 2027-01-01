# V4 Wave 1 — Round 5 Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent Security Architecture critic (did
not implement or fix V4 code). Scope: HEAD `f9952df7` on branch
`freebuff/186f5358ba4d2835c4843a04` over base `3ae4344a`; code is unchanged
since CI-tested `aa3e2e96` (later commits are docs updates and removal of
temporary workflow files). Reviewed `aegis/sandbox.py`,
`tests/test_sandbox_adversarial.py`, `tests/test_sandbox.py`,
`.github/workflows/ci.yml`, `deploy/security/README.md`,
`docs/THREAT_MODEL.md`, `README.md` and the round-4 fix records.

Checks run by this reviewer:

- `python3 -m unittest tests.test_sandbox_adversarial tests.test_v4_runtime_hardening tests.test_sandbox`
  -> `Ran 55 tests in 15.033s`, `OK (skipped=2)` (two real rootless container
  tests skip without the CI flags/runtimes).
- Inspected the extracted CI logs for run `53199565577` (head `aa3e2e96`,
  all 12 jobs `success`): `sandbox-adversarial` preflight/adversarial step
  `61 tests OK (skipped=2)`, real rootless Podman
  `test_rootless_podman_real` `Ran 1 test in 18.775s` `OK`, real gVisor
  `test_rootless_gvisor_real` `Ran 1 test in 9.625s` `OK`; gVisor tarball
  SHA-512 check printed `gvisor-x86_64.tar.bz2: OK`.
- Read `_container_seccomp_profile`, `build_rootless_command`,
  `_gvisor_rlimit_argv`, `run_rootless_sandboxed`, `probe_sandbox_isolation`,
  `ensure_sandbox_ready`, the container adversarial test and the CI install
  steps.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Explicit container seccomp profile | 8/10 | Rootless Podman and gVisor now receive a generated OCI `aegis-seccomp-v1` file (`--security-opt seccomp=...`) with escape syscalls denied and `clone3` returning ENOSYS. Real CI denied `mount`, `unshare`, `ptrace` and `sethostname` and reported `Seccomp: 2` on both backends. The clone namespace-flag rules and blocked list have no direct unit regression test (Low S-2). |
| gVisor limits without cgroups | 6/10 | `--runtime-flag ignore-cgroups` is correctly placed before `run`, and the wrapper sets RLIMIT_AS/CPU/NPROC/FSIZE before exec. Real gVisor CI proved single-process 512 MB allocation fails under a 64 MB limit, disk fill/ crash/ timeout fail and cleanup succeeds. However RLIMIT_AS is per-process only and no aggregate container memory limit or fork-exhaustion test exists (Medium S-1). |
| Work copy, secret boundary and cleanup | 8/10 | 0700 source copied to a readable disposable workdir; host-only secret, `/work` basename absence, env canary absence, post-run container and `aegis-container-work-*` absence all passed in real Podman/gVisor CI. `profile_dir` can leak on a copy failure before the `try` block (Low S-3). |
| CI wiring and evidence | 8/10 | Pinned gVisor release with SHA-512 check, sidecar directory installed to `/usr/local/bin/gvisor-bin`, image built/loaded into rootless Podman, and real Podman/gVisor checks passed in run `53199565577` (all 12 jobs success). Logs confirm the real tests, not only fakes. |
| Docs truth | 8/10 | Active docs now describe the explicit OCI profile, gVisor ignore-cgroups + guest rlimit wrapper and the recorded CI run instead of runtime-default seccomp; historical round-4 record carries a round-5 supersession note. Some wording says container profile is the "same" as unshare while it is a superset, but that is conservative for security. |

## 2. Findings

### V4R5-S-1 — Medium — gVisor `ignore-cgroups` leaves aggregate memory and process exhaustion unbounded and untested

- **Where:** `aegis/sandbox.py:1377-1439` (`build_rootless_command` adds
  global `--runtime-flag ignore-cgroups`, `--memory`/`--pids-limit` and
  `--memory` cgroup limit that gVisor ignores under this flag),
  `aegis/sandbox.py:1444-1469` (`_gvisor_rlimit_argv` sets per-process
  RLIMIT_AS/CPU/NPROC/FSIZE), `aegis/sandbox.py:1524-1534` (wrapper applied
  only to gVisor), and `tests/test_sandbox_adversarial.py:642-675` (real
  container test covers one 512 MB allocation, disk fill, crash and timeout,
  but no fork/process-count exhaustion or total-memory check).
- **Evidence:** Under `--ignore-cgroups`, gVisor drops the cgroup
  `--memory`, `--cpus` and `--pids-limit` enforcement. The replacement
  `RLIMIT_AS` is enforced per process, not per container. With the default
  `max_pids=64` and `max_memory_mb=256`, up to 64 processes (subject to
  RLIMIT_NPROC) could each map up to 256 MiB, i.e. roughly 16 GiB aggregate,
  while wall-clock timeout and `RLIMIT_CPU` bound time but not simultaneous
  allocation. The real CI test only allocates 512 MiB in one process; it never
  exercises a fork bomb or verifies RLIMIT_NPROC/aggregate memory under
  gVisor. `docs/THREAT_MODEL.md:55` and `README.md` list "fork/memory/disk
  exhaustion" among tested adversarial areas, so the claim is stronger than
  the real container coverage.
- **Why it matters:** Untrusted parser/tool code under `rootless-gvisor` can
  still pressure or exhaust host memory by forking a small number of children
  that each allocate up to the per-process limit; `ignore-cgroups` is
  required for gVisor in this CI/host setup, so this is the production gVisor
  path. The single-process memory bound is real and verified, but the
  aggregate/fork bound is not.
- **Required fix:** Either enforce an aggregate gVisor memory/process bound
  where the runtime supports it, or make the residual risk explicit and
  bounded (for example reduce the product of allowed processes and per-process
  memory or add a gVisor-supported aggregate limit), and add a real container
  test for fork/process-count exhaustion (and document aggregate memory as a
  per-process RLIMIT_AS limitation if it cannot be bounded by the wrapper).
  Update the threat-model/README wording so it does not imply aggregate
  gVisor memory or fork exhaustion is proven.
- **Acceptance check:** Real gVisor CI exercises a fork/process-count limit
  and fails closed when exceeded; docs state exactly which memory/process
  bounds are enforced by cgroups, per-process rlimits or documented residual
  risk, and no unverified aggregate claim remains.

### V4R5-S-2 — Low — Explicit container OCI profile has no direct unit regression test for clone namespace filtering and blocked syscall entries

- **Where:** `aegis/sandbox.py:88-127` (`_container_seccomp_profile`),
  `tests/test_sandbox.py:362-426` (asserts `seccomp=<path>` appears in the
  command and wrapper contains RLIMIT names, but not the generated JSON
  contents); `tests/test_sandbox_adversarial.py:610-624` exercises only
  `mount`, `unshare`, `ptrace`, `sethostname` in the real test.
- **Evidence:** No test calls `_container_seccomp_profile()` to assert the
  blocked-syscall list, `clone3` ENOSYS (`errnoRet` 38), or the
  `SCMP_CMP_MASKED_EQ` rules for `_CLONE_NAMESPACE_FLAGS`. A regression that
  dropped those rules would keep the current unit suite green; only the four
  named syscalls are checked against real Podman/gVisor.
- **Why it matters:** The profile is the primary syscall boundary for the
  container backends; clone namespace flags are a key escape-prevention rule
  and currently rely on code review rather than a direct test.
- **Required fix (optional Low):** Add a unit test asserting the generated
  profile denies the expected syscall names, returns errno 38 for `clone3`,
  and contains one masked-eq `clone` rule per namespace flag; optionally add
  a real-container clone(CLONE_NEWUSER/NEWNS) denial check if feasible.

### V4R5-S-3 — Low — Temp seccomp profile directory leaks when work-copy preparation fails

- **Where:** `aegis/sandbox.py:1510-1515` (`profile_dir` created and profile
  written before `_prepare_container_work_copy(cwd)`), and
  `aegis/sandbox.py:1516-1546` (`try/finally` starts only after the copy).
- **Evidence:** If `_prepare_container_work_copy` raises `SandboxError`
  (for example source tree over 2000 files / 32 MB or copy failure), no
  `finally` runs and `aegis-seccomp-*` remains under the host temp directory.
  The profile contains only the static seccomp JSON and the directory is
  0700, so impact is limited to temp-directory litter.
- **Why it matters:** Failure paths should not leak temp directories; repeated
  oversized inputs could accumulate profile files.
- **Required fix (optional Low):** Move profile creation/copy into the
  `try/finally` or clean up `profile_dir` in an except/finally around the
  early setup.

## 3. What was NOT verified

- Local VM has no `podman`, `runsc`, Docker daemon or Kubernetes cluster;
  real Podman/gVisor conclusions are from the extracted CI logs for run
  `53199565577` on `aa3e2e96`, not a local rerun. The current HEAD differs
  from `aa3e2e96` only in docs/review/temp-file cleanup.
- I did not rerun GitHub Actions or independently query the GitHub API for
  run `53199565577`; I read `/tmp/fullci` extracted from that run and the
  recorded docs. The log files show the real test names, timings and `OK`.
- No aggregate memory/fork-exhaustion test exists for either real container
  backend; aggregate memory under gVisor was not measured.
- Host AppArmor/SELinux enforcing mode, kernel/runtime escape, Docker/K8s
  live enforcement and live external providers were not run here.

## 4. Verdict

CHANGES REQUIRED
