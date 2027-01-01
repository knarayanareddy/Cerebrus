# V4 Wave 1 — Round 4 Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent Security Architecture critic (did
not implement or fix V4 code). Scope: local HEAD
`b29aa63499cb515355301373a9aa43c9a22bbad2` (clean tree) over base `3ae4344a`,
including the full V4 Wave 1 diff, round-3 fix commit `f0e62634`, V4-03 closure
commit `b29aa634`, `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`,
`docs/ARCHITECTURE_V4_ADDENDUM.md`, `deploy/security/README.md`,
`.github/workflows/ci.yml`, sandbox/parser/retest code and tests.

Checks run by this reviewer:

- `python3 -m unittest tests.test_sandbox_adversarial tests.test_v4_runtime_hardening`
  -> `Ran 25 tests in 3.615s`, `OK (skipped=2)` (the two real rootless
  container tests are skipped without the CI flag/runtime).
- `python3 -m unittest tests.test_retest tests.test_parser_isolation`
  -> `Ran 14 tests in 37.208s`, `OK`.
- Direct probe reproduction: `run_sandboxed` with
  `/opt/hostedtoolcache/Python/3.12.0/x64/bin/python3` as argv returned
  `SandboxUnavailable SANDBOX_UNAVAILABLE: sandbox setup failed:
  FileNotFoundError: ...`; a patched `sys.executable` probe returned
  `(False, "SANDBOX_UNAVAILABLE: ...")`.
- Checked `docs/reviews/v4-wave-1-round-2-fixes.md` and round-3 fix record for
  stray tool markup (`grep` found none).
- Reported facts: full Python suite on `f0e62634` passed 1222 tests
  `OK (skipped=15)` (`/tmp/full_f0e62634.log`). The full suite on `b29aa634`
  was not run by this reviewer; local VM has Linux unshare+seccomp but no
  podman/runsc/docker/K8s, and the new CI job has not run.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Round-3 High retest fix (V4R3-S-1) | 9/10 | Changed-source static hit now returns `CANNOT_CONFIRM`/`STATIC_HIT_REMAINS`; regression test and existing retest tests pass. |
| Round-3 skip/record fixes (V4R3-S-2/S-4) | 9/10 | Real Linux probe test no longer converts probe failure to skip; stray fix-record markup is gone. |
| Sandbox backend wiring and preflight | 4/10 | `AEGIS_SANDBOX_BACKEND`/`AEGIS_SANDBOX_IMAGE` dispatch and fail-closed checks exist, but the probe and parser use the host `sys.executable` path, which is outside the unshare rootfs and worker container image (V4R4-S-1). |
| Rootless container usability and secret boundary | 3/10 | The read-only container path bind-mounts a 0700 host workdir while running as uid 65534, so the probe and real tests fail; the real secret test places its canary inside the mounted cwd and checks the host path instead of `/work` (V4R4-S-2/S-3). |
| Container cleanup and seccomp enforcement | 4/10 | Timeout kills only the Podman client process group and still reports `cleanup="destroyed"` with no `podman rm -f` (V4R4-S-4); rootless backends do not install or verify a seccomp profile and the mount probe is satisfied by missing capabilities alone (V4R4-S-5). |
| Real Linux unshare adversarial tests | 8/10 | Blocked syscalls, escape/secret reads outside cwd, DNS/outbound network, fork/memory/disk exhaustion and crash/timeout cleanup are exercised and pass locally for the unshare+seccomp backend. |
| AppArmor/SELinux scope decision | 8/10 | `deploy/security/README.md` records an explicit host-MAC scope decision with owner and CI gate instead of an unstated gap; it still relies on container/pod controls and documents residual risk. |
| CI and docs truth | 5/10 | The new `sandbox-adversarial` job is correctly scoped and pins gVisor/checksum, but its step 56-60/79-91 cannot pass with setup-python's `/opt/hostedtoolcache` interpreter path; docs claim V4-03 cap closure while these defects and unexecuted CI remain. |

## 2. Findings

### V4R4-S-1 — High — Probe/parser target uses host `sys.executable`, which is outside the sandbox rootfs and worker image

- **Where:** `aegis/sandbox.py:173` (`probe_sandbox_isolation` passes
  `[sys.executable or "/usr/bin/python3", ...]` as target argv),
  `aegis/sandbox.py:597-606` (helper bind-mounts only `/usr` and `/usr/local`),
  `aegis/sandbox.py:770` (helper itself uses `sys.executable`),
  `aegis/tools.py:640`, `aegis/remediation.py:436`,
  `.github/workflows/ci.yml:48-60,77-91`,
  `tests/test_v4_runtime_hardening.py:91-101`.
- **Evidence:** GitHub Actions `actions/setup-python` installs Python under
  `/opt/hostedtoolcache/Python/<version>/...`; `sys.executable` is that host
  path. The unshare helper mounts only host `/usr` and `/usr/local` into the new
  rootfs, and the rootless worker image has `/usr/local/bin/python3` but no
  `/opt/hostedtoolcache`. In this VM, running
  `run_sandboxed(["/opt/hostedtoolcache/Python/3.12.0/x64/bin/python3", ...],
  seccomp=True)` returned:
  `SandboxUnavailable SANDBOX_UNAVAILABLE: sandbox setup failed:
  FileNotFoundError: [Errno 2] No such file or directory:
  '/opt/hostedtoolcache/Python/3.12.0/x64/bin/python3'`.
  Patching `aegis.sandbox.sys.executable` to that path made
  `probe_sandbox_isolation()` return `(False, "SANDBOX_UNAVAILABLE: unshare
  failed to start: ...")`. The same executable path is used by
  `sandboxed_scan_text` and `_behavior_spec`, so a production install whose
  interpreter is in a virtualenv or `/opt` fails closed with
  `PARSER_SANDBOX_UNAVAILABLE`.
- **Why it matters:** The new `sandbox-adversarial` CI job and the existing
  Ubuntu `python` job run the real probe under setup-python; the probe fails
  before rootless Podman or gVisor checks can run. The V4-03 acceptance check
  ("Linux CI exercises seccomp and rootless/container fail-closed behavior")
  cannot pass, and non-`/usr` production installations cannot use the sandboxed
  parser.
- **Required fix:** Resolve the target interpreter inside the sandbox rootfs /
  image (for example use `python3` from the sandbox `PATH`, or an explicit
  existing `/usr/local/bin/python3`/`/usr/bin/python3` chosen inside the
  sandbox), not host `sys.executable`. Keep helper invocation separate from
  target argv. Update `probe_sandbox_isolation`, `aegis/tools.py` and
  `aegis/remediation.py`, and add a regression test that simulates a host
  interpreter outside `/usr` and `/usr/local` (or runs with a symlinked venv
  path) and proves the real probe and parser still pass. Verify the CI job's
  setup-python path is handled.
- **Acceptance check:** Under a GitHub Actions setup-python layout the real
  probe returns `AEGIS_SANDBOX_OK`; `code.scan` and remediation behavior parsing
  work in production mode without host `/opt` paths; a regression test fails if
  target argv uses host `sys.executable`.

### V4R4-S-2 — High — Rootless container read-only path bind-mounts a 0700 host workdir while running as uid 65534

- **Where:** `aegis/sandbox.py:1224-1248` (`build_rootless_command` uses
  `cwd` directly for `writable=False` and adds `--user 65534:65534`),
  `aegis/sandbox.py:1292-1305` (`run_rootless_sandboxed` only prepares a copied
  workdir when `writable=True`), `aegis/sandbox.py:158`
  (`probe_sandbox_isolation` creates the marker directory with
  `tempfile.mkdtemp`, mode 0700), and
  `tests/test_sandbox_adversarial.py:404-406` (real rootless test also uses
  `tempfile.mkdtemp` as the mounted cwd).
- **Evidence:** Linux `tempfile.mkdtemp` creates mode `0700` owned by the
  runner user (confirmed locally: `oct(d.stat().st_mode & 0o777) == 0o700`).
  Rootless Podman maps container uid 65534 to an unprivileged subuid, not the
  runner uid that owns the host directory. With a read-only bind mount
  (`-v <0700-dir>:/work:ro`) the container process cannot traverse `/work` or
  read `marker.txt`/`hello.txt`. The writable path calls
  `_prepare_container_work_copy`, which chmods directories to 0777 and files to
  0666, but the read-only path has no equivalent copy or permission adjustment.
  The fake-Podman unit tests only echo `AEGIS_SANDBOX_OK` and never execute
  `/work` checks (`tests/test_sandbox_adversarial.py:285-343`), so local tests
  miss this.
- **Why it matters:** The CI real rootless Podman and gVisor steps
  (`ci.yml:79-91`) are expected to fail at `ensure_sandbox_ready()` /
  `probe_sandbox_isolation()` because `/work/marker.txt` is unreadable. The
  rootless backend is therefore not usable for the normal private workdir used
  by the worker and tests, and V4-03's closure claim is not met.
- **Required fix:** For `writable=False` in the rootless backend, copy the
  source tree into a disposable directory with permissions readable by uid
  65534 (skipping symlinks and bounding size like the unshare helper) and mount
  that copy read-only; or use an explicit ownership/mode mapping that is proven
  to work. Add a unit test that models a 0700 `cwd` and verifies the command
  path/mount permissions, and keep the real CI test.
- **Acceptance check:** Real rootless Podman and gVisor tests pass with a
  0700 source directory and prove `/work/hello.txt` is readable inside the
  container; the probe returns `AEGIS_SANDBOX_OK` in real rootless CI.

### V4R4-S-3 — Medium — Real rootless secret-read test puts the canary inside the mounted work tree and checks the wrong path

- **Where:** `tests/test_sandbox_adversarial.py:404-428`:
  `tmp = tempfile.mkdtemp(...)`, `secret = tmp / "host-secret-..."`,
  `secret.write_text("HOST-CANARY", ...)`, then container code checks
  `os.path.exists(%r) % str(secret)` (the host absolute path) and asserts
  `"secret": false`.
- **Evidence:** `tmp` is passed as `cwd=tmp` to `run_sandboxed`
  (`tests/test_sandbox_adversarial.py:418`), so the rootless backend bind-mounts
  the whole tree at `/work:ro`. The secret file is therefore visible at
  `/work/<secret-basename>` and readable by the target if permissions allow.
  The assertion only checks the host absolute path
  `/tmp/aegis-rootless-real-.../host-secret-...`, which is not where the file is
  mounted, so it passes even when the canary is present in `/work`. The unshare
  test was fixed to put its host secret outside `cwd`
  (`tests/test_sandbox_adversarial.py:113-128`), but the rootless real test was
  not.
- **Why it matters:** This test is the main CI evidence that the rootless
  backend protects host secrets, and it does not test a host-only secret. A
  rootless bind-mount or path-translation regression could expose host secrets
  under `/work` while this test still reports green.
- **Required fix:** Create the canary in a separate host directory outside the
  `cwd` mounted into the container (for example a sibling `tempfile.mkdtemp`
  cleaned up after the test), assert its host path is not visible and that
  `/work` does not contain its basename, and keep checking the host absolute
  path fails. Also assert the canary content does not appear in output.
- **Acceptance check:** The rootless real test fails if the canary is placed
  in the mounted `cwd`, and passes only when no host-only canary path/content
  is visible inside `/work`.

### V4R4-S-4 — Medium — Rootless timeout/crash cleanup is not implemented, but the result always claims `cleanup="destroyed"`

- **Where:** `aegis/sandbox.py:1310-1332` (`run_rootless_sandboxed` starts
  `podman` with `start_new_session=True`, calls `_read_capped`, and returns
  `cleanup="destroyed"` unconditionally); `aegis/sandbox.py:1233` uses
  `podman run --rm` with no container name/cidfile and no `podman rm -f`;
  `aegis/sandbox.py:444,454` (`_read_capped` only kills the process group of
  the Podman client on timeout); `tests/test_sandbox_adversarial.py:402-428`
  checks only a short successful run, not timeout/crash cleanup.
- **Evidence:** On timeout, `_read_capped` sends `SIGKILL` to the process
  group of the `podman` client. The container process is supervised by Podman's
  conmon/runtime and is not guaranteed to be in that client process group; a
  foreground `podman run` killed with `SIGKILL` can leave the container
  running. `--rm` removes the container only when its main process exits. The
  function has no container name, cidfile or `podman rm -f` cleanup, yet returns
  `cleanup="destroyed"` for both success and timeout. The real rootless test
  never exercises a timeout or crash.
- **Why it matters:** Untrusted parser/tool code can run until timeout; the
  container backend can leave the untrusted process alive after the worker
  reports cleanup success. This violates the cleanup acceptance check and can
  consume CPU/memory/scratch after the action returns. The unshare backend's
  cleanup tests do not cover the container backend.
- **Required fix:** Give each rootless container a unique name or cidfile
  (bounded length, no user input), and in `finally`/timeout cleanup run
  `podman rm -f --ignore <name>` (or use `podman run --rm` plus explicit
  `podman kill`/`rm -f`) and report actual cleanup state rather than always
  `destroyed`. Add real rootless timeout/crash cleanup tests (assert no
  container/process remains via `podman ps`/`podman ls` or process check) and
  unit tests with a fake podman that records cleanup calls.
- **Acceptance check:** Rootless timeout and crash paths invoke cleanup and
  leave no named container/process; `cleanup` reflects the actual result; CI
  real rootless test covers timeout and cleanup.

### V4R4-S-5 — Medium — Rootless backends do not enforce or verify seccomp despite production `seccomp_required` claims

- **Where:** `aegis/sandbox.py:1232-1249` (`build_rootless_command` has no
  `--security-opt seccomp=...`; only `no-new-privileges`),
  `aegis/sandbox.py:1328` (`seccomp="container-runtime-default"` or
  `"gvisor-runtime"`), `aegis/sandbox.py:192-224` (`ensure_sandbox_ready`
  checks `seccomp_available()` only for `unshare`),
  `aegis/sandbox.py:166-169` (probe considers `mount` EPERM/EACCES/ENOSYS
  sufficient), `deploy/security/README.md:22-23` ("Any missing ... seccomp
  capability ... stops production startup").
- **Evidence:** For rootless Podman/gVisor, `run_sandboxed` sets
  `seccomp_requested=True` in production, but the container branch never
  checks `seccomp_available()`, never passes an explicit seccomp profile, and
  never verifies that the runtime's seccomp profile is active. Podman's default
  profile can be overridden in `containers.conf` (`seccomp_profile=unconfined`),
  and the mount probe is not proof of seccomp: the container runs as
  unprivileged uid 65534 with `--cap-drop ALL`, so `mount(..., "tmpfs", ...)`
  returns `EPERM`/`EACCES`/`ENOSYS` even with seccomp disabled. The result label
  `container-runtime-default` is not an enforcement check.
- **Why it matters:** A production deployment selecting
  `AEGIS_SANDBOX_BACKEND=rootless-podman` can start with seccomp unconfined and
  still pass the startup probe, while docs claim seccomp capability is
  required. This weakens the defense-in-depth that the V4-03 cap closure says
  is enforced.
- **Required fix:** Either pass an explicit pinned seccomp profile to Podman
  (for example a repository `deploy/security/seccomp.json` with the same
  blocked syscall set, mounted read-only into the Podman invocation) or verify
  inside the child that `/proc/self/status` reports `Seccomp: 2` on the
  container/gVisor backend and fail the probe if it is `0`/absent; document
  exactly which profile applies to each backend. Add a unit test where a fake
  runtime prints `Seccomp:\t0` or writes an unconfined profile and the probe
  rejects it; keep `seccomp="aegis-seccomp-v1"` or a truthful verified label.
- **Acceptance check:** Production container backends fail closed when seccomp
  is unconfined or unverifiable; the probe asserts active seccomp rather than
  only mount denial; docs match the enforced behavior.

## 3. What was NOT verified

- Full Python suite on `b29aa634`: not run by this reviewer; reported full
  suite on `f0e62634` is 1222 tests `OK (skipped=15)`. Targeted round-4
  security-relevant tests ran 25 + 14 tests OK (2 rootless skips).
- Real rootless Podman, gVisor `runsc`, Docker image build/run, Kubernetes or
  Compose execution: no binaries/cluster in this VM; the new CI job has not
  run. All rootless real-test conclusions above are from code and local
  permission/probe reproduction, not a live Podman/gVisor run.
- Native `cryptography` runtime, live PostgreSQL fresh-schema migration test,
  and external targets: not run here (skip/absent).
- CI `sandbox-adversarial` checksum/install commands were inspected but not
  executed on GitHub Actions; setup-python interpreter path behavior is based
  on standard Actions layout and the local `/opt/...` reproduction.

## 4. Verdict

CHANGES REQUIRED
