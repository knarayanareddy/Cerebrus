# V4 Wave 1 — Round 4 Findings Fix Record

Date: 2027-01-01. Scope: round-4 critic records on HEAD `b29aa634` plus round-4
fixes:

- `docs/reviews/v4-wave-1-round-4-security.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-4-assurance.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-4-product.md` — `CHANGES REQUIRED`

> Round-5 update (2027-01-01): the runtime-default seccomp statement in this
> historical record was superseded. Container backends now receive an explicit
> OCI `aegis-seccomp-v1` profile (see `v4-wave-1-round-5-fixes.md`). CI run
> `53199565577` on `aa3e2e96` passed the real rootless Podman and gVisor
> checks, so the open V4-03 CI cap described below is closed.

## Fixes applied

### Security and Assurance

- **V4R4-S-1 / V4R4-A-2 (High) — host `sys.executable` path passed into sandbox
  rootfs/container image.** Added `AEGIS_SANDBOX_PYTHON` with default
  `python3`; `probe_sandbox_isolation`, `aegis/tools.py:sandboxed_scan_text`
  and `aegis/remediation.py:_behavior_spec` now execute the target interpreter
  inside the sandbox rootfs/image. The unshare helper still uses the host
  interpreter only before `pivot_root`. Tests simulate a venv/setup-python
  symlink outside `/usr` and pass the real probe plus parser/remediation paths.
- **V4R4-S-2 (High) — read-only rootless container mounted a private 0700 host
  workdir for uid 65534.** `build_rootless_command` now requires `host_workdir`;
  `run_rootless_sandboxed` always copies the tree to a disposable directory
  with readable permissions (skipping symlinks and enforcing the 2000-file /
  32 MB copy limit). Test models a 0700 directory and proves mode 0777 copy,
  readable `hello.txt`, excluded symlink and removed copy after run.
- **V4R4-S-3 (Medium) — real rootless secret test placed its canary in the
  mounted tree.** The canary now lives in a separate host-only temp directory;
  the test checks the host path, `/work` basename absence and output content.
- **V4R4-S-4 (Medium) — rootless timeout/crash cleanup was not real.** Each
  container gets a unique `aegis-sb-<hex>` name; `run_rootless_sandboxed`
  force-removes it with `podman rm -f --ignore <name>` in `finally` and reports
  the actual cleanup state (`destroyed` or `cleanup_failed`). Unit tests cover
  timeout cleanup, cleanup failure and name consistency; the real container
  test covers timeout, crash, resource exhaustion and absence of leftover
  `aegis-sb-*` containers and work copies.
- **V4R4-S-5 / V4R4-A-5 (Medium) — container backends skipped seccomp
  enforcement/verification.** Production container startup now checks
  `seccomp_available()`; the isolation probe requires `Seccomp: 2` from
  `/proc/self/status` in addition to mount denial. Container backends use the
  runtime-default seccomp policy (gVisor `release-20261231.0` enables OCI
  seccomp by default); an unconfined runtime fails the probe. Tests cover
  missing seccomp capability and a weak `seccomp=0` report.
- **V4R4-A-1 (High) — CI built image in Docker store but ran rootless Podman.**
  The `sandbox-adversarial` job now builds with Docker, loads the image with
  `docker save aegis-worker:ci | podman load`, tags/verifies it with
  `podman image exists aegis-worker:ci`, then runs real rootless Podman and
  gVisor tests.
- **V4R4-A-3 (High) — container PATH hid `/usr/local/bin/python3`.**
  Container commands now use `PATH=/usr/local/bin:/usr/local/sbin:/usr/bin:/bin`
  via `_container_env`; unit tests assert this PATH.
- **V4R4-A-4 (Medium) — real container tests did not exercise adversarial or
  cleanup requirements.** Real rootless Podman/gVisor tests now cover blocked
  syscalls, secret/escape reads, DNS/outbound network, memory/disk exhaustion,
  crash/timeout cleanup, `--ulimit cpu` and post-run container/work-copy
  absence; CI step names match the checks.

### Product and Provenance

- **V4R4-P-1 (Medium) — missing Wave 1 ownership rows.** `docs/EXPERTS_V4.md`
  §2a now covers `.github/workflows/ci.yml`, `docs/THREAT_MODEL.md`,
  `deploy/README.md` and `tests/test_truncation_visibility.py` with explicit
  one-writer Wave 1 assignments and later-wave handoffs. `deploy/security/**`
  and `tests/test_sandbox_adversarial.py` are in the Runtime & Crypto owner row.
- **V4R4-P-2 (Medium) — stale README verification rows.** README now records
  local real-unshare adversarial seccomp verification, distinguishes
  unverified rootless Podman/gVisor/Docker/K8s execution, and records the
  `f0e62634` full suite (`Ran 1222 tests`, `OK (skipped=15)`).
- **V4R4-P-3 (Low) — workflow wording.** `deploy/security/README.md` and
  `deploy/README.md` now distinguish the defined `sandbox-adversarial` job
  from an executed CI result.

## Open cap and honest status

- **V4R4-A-6 (Low) / V4-03 cap remains open.** The local VM has Linux
  `unshare` + seccomp only; Podman, gVisor `runsc`, Docker and Kubernetes are
  absent, and the `sandbox-adversarial` workflow has not run. The roadmap,
  panel and README keep V4-03 open until that CI job passes with a recorded run
  ID and artifacts. No production-ready or "better than all four" claim is
  made; Waves 2–5 remain unfinished and V4-13 benchmark has not run.
- Host AppArmor/SELinux remains an explicit documented scope decision with
  owner Runtime & Crypto and CI gate in `deploy/security/README.md`.

## Checks run

- Round-4 fix focused suite:
  `python3 -m unittest tests.test_sandbox_adversarial tests.test_sandbox tests.test_v4_runtime_hardening tests.test_parser_isolation tests.test_release_artifacts tests.test_deploy_manifests`
  -> `Ran 124 tests in 31.434s`, `OK (skipped=3)` (2 rootless container
  skips + 1 console-build skip).
- Earlier full suite on `f0e62634` before V4-03 closure: `Ran 1222 tests in
  484.443s`, `OK (skipped=15)`.
- Full suite on `b29aa634` had one failure in
  `tests.test_fuzz.FuzzCorpusTests.test_cli_zero_budget_exits_zero` while the
  tree was being edited; rerunning that test alone passed. A fresh full suite
  on the final round-4 fix tree is recorded below when complete.

## Final fixed-tree full suite

- Ran `python3 -m unittest discover -s tests -t .` on round-4 fix commit
  `90ec3763` (Linux VM, no Podman/Docker/K8s): `Ran 1246 tests in 625.905s`,
  `OK (skipped=17)`. Skips are environment-dependent (live PostgreSQL,
  native `cryptography`, console build, two real rootless container tests).
  Two docs-only ownership/truth edits followed in a docs-only commit; Python
  code is unchanged.
