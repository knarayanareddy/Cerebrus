# AEGIS Deployment Security Boundaries (V4-03)

Date: 2027-01-01. Owner: Runtime & Crypto expert (`docs/EXPERTS_V4.md`).
Review gate: CI job `sandbox-adversarial` plus structural manifest tests in
`tests/test_deploy_manifests.py` and `tests/test_v4_runtime_hardening.py`.

## Enforced by repository code and manifests

- Production worker image sets `AEGIS_REQUIRE_NATIVE_CRYPTO=1` and
  `AEGIS_SANDBOX_MODE=production`. Startup preflight fails closed when native
  `cryptography` or the selected sandbox backend is unavailable.
- Kubernetes worker and control-plane pods run as uid 10001 with
  `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, all
  capabilities dropped, `hostNetwork/hostPID/hostIPC: false`, and
  `seccompProfile: RuntimeDefault` under the `restricted` Pod Security
  Standard. NetworkPolicy denies all ingress/egress by default.
- The default sandbox backend is `unshare` with the built-in
  `aegis-seccomp-v1` filter. `AEGIS_SANDBOX_BACKEND=rootless-podman` or
  `rootless-gvisor` plus `AEGIS_SANDBOX_IMAGE` routes R0/R1 child processes
  through rootless Podman or gVisor `runsc` with read-only rootfs, no network,
  dropped capabilities, CPU-time/PID/memory/file-size limits, `no-new-privileges`
  and a disposable readable work copy. Container backends receive an explicit
  OCI `aegis-seccomp-v1` seccomp profile (same blocked escape syscalls and
  denied clone namespace flags as the unshare filter; `clone3` returns ENOSYS);
  gVisor adds `--runtime-flag ignore-cgroups` and a guest wrapper for
  RLIMIT_AS/CPU/NPROC/FSIZE because cgroup limits are ignored. The startup
  probe requires `Seccomp: 2` from `/proc/self/status` plus mount denial, so an
  unconfined runtime fails closed.
- Any missing backend, runtime, image, namespace/seccomp capability or failed
  startup probe stops production startup. There is no silent insecure fallback.
  Child targets use `python3` from the sandbox rootfs/image (or trusted
  `AEGIS_SANDBOX_PYTHON`), never a host-only interpreter path.
- CI job `sandbox-adversarial` ran and passed in CI run `53199565577` on
  `aa3e2e96` (2027-01-01): real Linux unshare+seccomp preflight and adversarial
  tests (61 tests OK, 2 skipped), real rootless Podman check (1 test OK,
  18.775s), and real gVisor check (1 test OK, 9.625s), after building the worker
  image and loading it into rootless Podman.

## AppArmor and SELinux scope decision

Host-level AppArmor and SELinux mandatory access control is **not enabled by
repository defaults**. This is an explicit, documented scope decision, not an
unverified claim:

- The worker's default sandbox creates user/mount/PID/network namespaces and
  bind-mounts a read-only root filesystem. A portable mandatory AppArmor or
  SELinux policy that both allows that helper and denies host escape is
  host-distribution specific and cannot be verified in this repository's VM or
  in generic Kubernetes clusters.
- Container and pod controls above (seccomp, rootless user namespaces, dropped
  capabilities, read-only root filesystem, non-root user, NetworkPolicy,
  restricted PSS) are the required isolation boundary for V4-03. Operators on
  AppArmor/SELinux hosts may add their own host profile in enforcing mode.
- Residual risk: host-level MAC bypass by a kernel or runtime escape is outside
  the repository-enforced boundary. Owner: Runtime & Crypto. Review gate:
  `sandbox-adversarial` CI job; re-review with V4-10 (control-plane operations)
  and V4-12 (release/supply chain) hardening work.

## Verification status

- Local Linux VM: real `unshare` + `aegis-seccomp-v1` preflight and adversarial
  tests run here. Rootless Podman, gVisor `runsc`, Docker image builds and
  Kubernetes execution are not installed in this VM; their CI evidence is run
  `53199565577` on `aa3e2e96` (CI success, including `sandbox-adversarial`,
  Compose and Kind jobs). Local live container/K8s results are unverified here.
