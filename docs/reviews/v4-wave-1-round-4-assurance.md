# V4 Wave 1 — Round 4 Correctness & Assurance Review

Date: 2027-01-01. Reviewer: fresh independent Correctness & Assurance critic
(did not implement or fix V4 code). Scope: local HEAD `b29aa634` (clean) over
base `3ae4344a`, focusing on V4-03 closure commit `b29aa634` over `f0e62634`,
plus V4-02 proof/retest and V4-04 migration changes.

Checks run by this reviewer:

- `python3 -m unittest tests.test_sandbox_adversarial tests.test_v4_runtime_hardening tests.test_retest`
  -> `Ran 33 tests in 34.037s`, `OK (skipped=2)`.
- Local probe simulation with `sys.executable` set to a GitHub Actions
  `setup-python` style path
  (`/opt/hostedtoolcache/Python/3.12.0/x64/bin/python3`):
  `probe_sandbox_isolation()` returned
  `(False, 'SANDBOX_UNAVAILABLE: unshare failed to start: unshare: failed to execute /opt/hostedtoolcache/Python/3.12.0/x64/bin/python3: No such file or directory')`.
- Read the `3ae4344a..b29aa634` diff, `.github/workflows/ci.yml`,
  `aegis/sandbox.py`, `tests/test_sandbox_adversarial.py`,
  `tests/test_retest.py`, `deploy/security/README.md` and deploy manifests.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| V4-02 proof/verification and retest | 8/10 | Round-3 false-`FIXED` defect is fixed with `static_matched` -> `CANNOT_CONFIRM/STATIC_HIT_REMAINS`; changed-source and unchanged-source tests pass. No new defect found in V4-02 logic. |
| V4-03 unshare adversarial coverage | 8/10 | Real local unshare+seccomp tests now cover blocked syscalls, secret/escape reads, DNS/network, fork/memory/disk exhaustion, crash/timeout cleanup; they pass locally and `AEGIS_REQUIRE_REAL_SANDBOX=1` fails instead of skipping. |
| V4-03 rootless Podman/gVisor production wiring | 3/10 | `run_sandboxed` dispatch and fail-closed prerequisites exist, but the container execution path is not actually runnable with the shipped Alpine worker image and setup-python/venv hosts: host `sys.executable` is passed into the container/rootfs, and PATH `/usr/bin:/bin` hides `/usr/local/bin/python3`. |
| V4-03 Linux CI evidence | 2/10 | The new `sandbox-adversarial` job builds the image with Docker, then asks rootless Podman to run `aegis-worker:ci`; Docker and Podman use separate image stores, so the Podman/gVisor steps cannot use the built image. CI has not run, and both jobs would fail as written. |
| V4-04 migration discovery/guards | 8/10 | No new issue found in this diff; earlier strict discovery/0005 guard tests remain. |
| Honest claims and cap status | 6/10 | Docs say container/CI results are unverified in this VM, but the roadmap and `deploy/security/README.md` describe the CI gate as implemented evidence while the gate itself cannot pass as written and the container backend does not enforce the documented `aegis-seccomp-v1` profile. |

## 2. Findings

### V4R4-A-1 — High — CI builds the worker image with Docker, then rootless Podman cannot see it

- **Where:** `.github/workflows/ci.yml:77-91` (`docker build ... -t
  aegis-worker:ci` at line 78; rootless Podman/gVisor test steps at lines
  79-91 with `AEGIS_TEST_SANDBOX_IMAGE: "aegis-worker:ci"`).
- **Evidence:** The image is created in the Docker daemon image store. The
  tests select `AEGIS_SANDBOX_BACKEND=rootless-podman` / `rootless-gvisor`,
  and `run_rootless_sandboxed` executes `podman run ... aegis-worker:ci`
  (`aegis/sandbox.py:1232-1253`). Rootless Podman does not read Docker's
  image store; it will try to pull `aegis-worker:ci` from a registry and fail
  with an image-not-found/pull error. No `podman load`, `podman build`, or
  image-transfer step exists in the job.
- **Why it matters:** The V4-03 closure evidence (real rootless Podman and
  gVisor runs) cannot be produced. The job fails at its first container test,
  so the remaining V4-03 cap is still open despite the new workflow.
- **Required fix:** Build the image with `podman build -f
  deploy/docker/worker.Dockerfile -t aegis-worker:ci .` after installing
  Podman, or explicitly `docker save aegis-worker:ci | podman load` before the
  rootless tests. Verify `podman image exists aegis-worker:ci` in the job.
- **Acceptance check:** The Linux CI job reaches and runs
  `RootlessContainerSandboxTests.test_rootless_podman_real` and
  `test_rootless_gvisor_real` against the locally built image, with the image
  present in Podman's store.

### V4R4-A-2 — High — Container/unshare sandbox passes the host Python path into a different root filesystem

- **Where:** `aegis/sandbox.py:172-180` (`probe_sandbox_isolation` passes
  `sys.executable` as child `argv[0]`); `aegis/sandbox.py:935-955` (container
  dispatch forwards `argv` unchanged); `aegis/sandbox.py:770-774` (unshare
  helper runs host `sys.executable`, then the child executes the same
  `argv[0]` after `pivot_root`); `aegis/tools.py:639-641` and
  `aegis/remediation.py:435-437` (same host `sys.executable` for parser
  children).
- **Evidence:** On GitHub Actions with `actions/setup-python`, `sys.executable`
  is under `/opt/hostedtoolcache/Python/...`, not under `/usr`. The unshare
  helper rootfs only bind-mounts `/usr` and `/usr/local`
  (`aegis/sandbox.py:540-552` area); the Alpine worker image has Python at
  `/usr/local/bin/python3`, not `/opt/hostedtoolcache`. A local simulation with
  `sys.executable=/opt/hostedtoolcache/Python/3.12.0/x64/bin/python3` made
  `probe_sandbox_isolation()` fail closed with `SANDBOX_UNAVAILABLE: unshare
  failed to execute ... No such file or directory`.
- **Why it matters:** The new `sandbox-adversarial` preflight step
  (`ci.yml:56-60`) runs `test_v4_runtime_hardening`/`test_sandbox_adversarial`
  under setup-python and will fail. In production on a venv/embedded Python
  host, `ensure_sandbox_ready` and parser/remediation calls fail closed
  unnecessarily, and the rootless-container tests fail in CI before reaching
  the container. The code works on this VM only because `sys.executable` is
  `/usr/bin/python3`.
- **Required fix:** Resolve the sandbox child interpreter separately from the
  host interpreter: use a trusted configurable path (for example
  `AEGIS_SANDBOX_PYTHON`, default `python3` for the container image and
  `sys.executable` only when it exists in the target rootfs), or bind the host
  interpreter directory read-only into the unshare rootfs. Apply the same
  resolution to `probe_sandbox_isolation`, `sandboxed_scan_text` and
  remediation `_behavior_spec`. Add a regression test using a temporary
  executable outside `/usr` or a mocked non-`/usr` `sys.executable`.
- **Acceptance check:** Real Linux sandbox tests pass with the Python binary
  in a non-`/usr` path (such as a venv or setup-python path), and the
  production preflight probe passes in both unshare and rootless container
  backends on the CI runner.

### V4R4-A-3 — High — Container backend overwrites PATH so `python3` is not found in the Alpine worker image

- **Where:** `aegis/sandbox.py:56-60` (`DEFAULT_ENV["PATH"] =
  "/usr/bin:/bin"`), `aegis/sandbox.py:944` and `aegis/sandbox.py:1250-1252`
  (rootless container receives `_base_env(env)`), and
  `tests/test_sandbox_adversarial.py:416-423` (real container test runs
  `["python3", ...]`).
- **Evidence:** `deploy/docker/worker.Dockerfile:7` uses
  `python:3.12-alpine`; Python in that image is installed at
  `/usr/local/bin/python3` (image default PATH includes `/usr/local/bin`).
  `run_rootless_sandboxed` passes `-e PATH=/usr/bin:/bin`, replacing the
  image PATH, so `python3` in the real container test is not resolvable. The
  local container test could not run here (no podman), but the command
  construction is deterministic from the code and `_base_env` output checked
  locally (`base env PATH: /usr/bin:/bin`).
- **Why it matters:** Even after fixing the image-store mismatch in
  V4R4-A-1, the rootless Podman/gVisor real test and any caller that uses a
  short command name such as `python3` fail inside the container. The claimed
  real container evidence still cannot pass.
- **Required fix:** Preserve the container image's standard PATH (for example
  `/usr/local/bin:/usr/local/sbin:/usr/bin:/bin`) for container backends, or
  pass an absolute container interpreter path. Keep the restricted host
  environment for the unshare backend. Add a unit assertion for the container
  `PATH` argument and ensure the real container test resolves `python3`.
- **Acceptance check:** `build_rootless_command` retains `/usr/local/bin`, and
  the real rootless Podman/gVisor tests execute `python3` successfully inside
  `python:3.12-alpine`.

### V4R4-A-4 — Medium — Real container tests do not exercise the adversarial requirements or cleanup checks they claim

- **Where:** `tests/test_sandbox_adversarial.py:387-435`
  (`RootlessContainerSandboxTests` runs only `ensure_sandbox_ready`,
  `probe_sandbox_isolation`, one `secret`/`hello` child, and checks
  `result.cleanup == "destroyed"`), `.github/workflows/ci.yml:79-91`
  (steps named "adversarial check"), and `aegis/sandbox.py:1257-1330`
  (`run_rootless_sandboxed` has no seccomp-profile installation or CPU-time
  rlimit).
- **Evidence:** The real container test verifies one `mount` denial inside the
  probe and one host-path absence. It does not run blocked-syscall checks
  (unshare/ptrace/sethostname), DNS/outbound network blocking, fork/memory/disk
  exhaustion, child crash/timeout cleanup, or a post-run check that
  disposable work copies / temp dirs are removed. `result.cleanup` is a
  hard-coded string in `run_rootless_sandboxed` (`aegis/sandbox.py:1319-1321
  area`), not proof of cleanup. The container backend also does not install
  `aegis-seccomp-v1` (no `--security-opt seccomp=...`) and drops
  `max_cpu_seconds`; it relies on the runtime default and `--cpus 1`.
- **Why it matters:** The V4-03 acceptance check requires adversarial tests for
  blocked syscalls, escape attempts, secret reads, DNS rebinding,
  fork/memory/disk exhaustion and parser crash isolation on Linux CI. The
  container/gVisor path is the new production backend, yet its real tests
  cover only a small subset and can pass with different runtime-default
  syscall behavior than the built-in profile. `cleanup="destroyed"` is a label,
  not a check.
- **Required fix:** Run the adversarial test matrix (or a focused equivalent)
  under the real rootless Podman and gVisor backends, including blocked
  syscalls, network/DNS denial, resource exhaustion, crash/timeout and
  post-run temp/work-copy absence. Either apply a documented seccomp profile
  and CPU-time limit to the container backend or explicitly scope the
  container runtime default in `deploy/security/README.md` and the roadmap,
  and update the CI step names to match what they test.
- **Acceptance check:** CI logs show blocked syscalls and cleanup checks
  passing inside real rootless Podman and gVisor containers, and no claims
  exceed what those tests exercise.

### V4R4-A-5 — Medium — Production container backend skips the documented seccomp capability check

- **Where:** `aegis/sandbox.py:210-224` (`ensure_sandbox_ready` only checks
  `seccomp_available()` for the `unshare` branch; container branch calls
  `_require_container_prerequisites`), `aegis/sandbox.py:911-955`
  (`seccomp_requested = True` in production but container dispatch does not
  use or validate it), and `deploy/security/README.md:13-18` (states missing
  "namespace/seccomp capability" stops production startup and describes
  `aegis-seccomp-v1` as the production filter).
- **Evidence:** With `AEGIS_SANDBOX_BACKEND=rootless-podman` or
  `rootless-gvisor`, `ensure_sandbox_ready()` never calls
  `seccomp_available()`, and `run_sandboxed()` forwards to
  `run_rootless_sandboxed()` without the `aegis-seccomp-v1` profile
  (`aegis/sandbox.py:1232-1253` has only `--security-opt
  no-new-privileges`). `probe_sandbox_isolation()` checks only one `mount`
  denial, which the container runtime default may satisfy even when the
  documented profile is not active. `SandboxResult.seccomp` is reported as
  `container-runtime-default`/`gvisor-runtime`, not `aegis-seccomp-v1`.
- **Why it matters:** The documentation and roadmap claim production seccomp
  is enforced with `aegis-seccomp-v1`/fail-closed capability checks, but the
  container branch silently uses a different policy. That is an assurance and
  claim mismatch on the newly wired production path.
- **Required fix:** Either apply the built-in profile (or a pinned equivalent
  seccomp file) to the container backend and fail startup when the runtime
  cannot enforce it, or explicitly document that container backends use the
  runtime default/gVisor policy and remove the contradictory
  seccomp-capability claim. Add tests that assert the chosen behavior and
  result `seccomp` label.
- **Acceptance check:** Documentation matches the actual backend policy;
  production startup fails when the selected backend cannot enforce its
  declared policy; tests cover the mismatch case.

### V4R4-A-6 — Low — Round-3 cap is still open; CI artifacts cannot be claimed as closure evidence

- **Where:** `docs/ROADMAP_V4.md:204-215` and `:660-675` (says V4-03
  backends/CI/adversarial work are implemented/CI-gated), `docs/EXPERTS_V4.md`
  Wave 1 tracker, and `.github/workflows/ci.yml` (no CI run exists for
  `b29aa634` in this local session).
- **Evidence:** This reviewer could run only local unshare tests (33 tests OK,
  2 skipped). Docker/Kubernetes/Podman/gVisor are absent here and the workflow
  job has the failures above. The docs appropriately label local VM container
  execution unverified, but "CI `sandbox-adversarial` runs..." is not the
  same as a passing run; no run ID/artifact exists, and the job as written
  would fail.
- **Why it matters:** V4-03 cap closure and production readiness must not be
  inferred from a workflow file that has not run and cannot pass. The
  roadmap's "cap closed" wording should wait for a real Linux CI run after
  fixes.
- **Required fix:** Keep V4-03 explicitly open until the fixed CI job passes
  with real unshare/Podman/gVisor evidence; record the run ID/artifacts and
  update roadmap/panel status only after that run.
- **Acceptance check:** A linked CI run on the fix head passes
  `sandbox-adversarial` and the roadmap records the run ID and any remaining
  scoped-out MAC risk.

## 3. What was NOT verified

- Full Python suite on `b29aa634` was not completed by this reviewer; the
  reported full suite pass (`1222 tests OK, 15 skipped`) was on `f0e62634`,
  before the V4-03 closure commit. This reviewer ran 33 focused tests on
  `b29aa634` (`OK (skipped=2)`).
- Real rootless Podman, gVisor `runsc`, Docker image builds, Compose, Kind and
  Kubernetes execution were not available in this VM. Findings about CI image
  storage and PATH are from code/command construction and a local
  `sys.executable` probe simulation, not from a live container run.
- The new `sandbox-adversarial` GitHub Actions job has not run in CI; run IDs
  and artifacts do not exist yet.
- AppArmor/SELinux enforcement was not run; only the scope document was read.
- Live PostgreSQL, Google Cloud/gVisor download checksum, browser/Playwright
  E2E, LLM/GitHub/Neo4j adapters and the V4-13 benchmark were not run here.

## 4. Verdict

CHANGES REQUIRED
