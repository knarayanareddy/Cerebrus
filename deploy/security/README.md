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
  dropped capabilities, CPU-time/PID/memory limits, `no-new-privileges` and a
  disposable readable work copy. Container backends use the runtime-default
  seccomp policy (gVisor release-20261231.0 enables OCI seccomp by default);
  the startup probe requires `Seccomp: 2` from `/proc/self/status` and mount
  denial, so an unconfined runtime fails closed.
- Any missing backend, runtime, image, namespace/seccomp capability or failed
  startup probe stops production startup. There is no silent insecure fallback.
  Child targets use `python3` from the sandbox rootfs/image (or trusted
  `AEGIS_SANDBOX_PYTHON`), never a host-only interpreter path.
- CI job `sandbox-adversarial` is defined to run real Linux unshare+seccomp
  preflight and adversarial tests (blocked syscalls, escape/secret reads,
  DNS/outbound network, fork/memory/disk exhaustion, crash/timeout cleanup),
  plus real rootless Podman and gVisor container checks. The workflow has not
  been executed yet in this branch's local session.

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
  Kubernetes execution are wired and defined for CI job `sandbox-adversarial`;
  they are not installed in this VM and that workflow has not run, so their
  live results are unverified until CI runs.
