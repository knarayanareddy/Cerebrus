# ADR-0012: Namespace sandbox for R2/R3 tools and two-action R3 lab proof

- Status: Accepted (v1.0)
- Date: 2026-12-29

## Context

v0.1 ran only R0/R1 tools in-process. v1.0 adds active tools (`http.active_probe`,
`terminal.session`, `python.session`, `browser.session`) and a lab impact proof
(`proof.lab_demo`), plus sandboxed execution of remediation tests. The brief requires
default-deny egress, a sandbox and fail-closed behavior, but this environment has no Docker
daemon, no VM runtime and no cloud.

## Decision

1. **OS sandbox backend (`aegis/sandbox.py`)**: use Linux `unshare` user, mount, PID,
   network, IPC and UTS namespaces; a minimal chroot with no host filesystem; loopback-only
   networking when requested; a writable **copy** of the asset (read-only source semantics);
   rlimits, timeout kill and scratch cleanup. If namespaces or `unshare` are unavailable,
   **fail closed** with `SANDBOX_UNAVAILABLE`. A library-only `allow_insecure` mode
   (`rlimit-only`) exists for tests and is labeled honestly in output.
2. **Docker backend**: present as an optional adapter but not verified here. It rejects
   loopback-only requests and writable host mounts; never claim stronger semantics than the
   tested namespace backend.
3. **Browser tool**: `browser.session` requires an external `BROWSER_DRIVER` process. None
   is shipped; without one it returns `BROWSER_UNAVAILABLE` and does not pretend to browse.
4. **R2 tools** require a signed single-use approval matching the action hash, tenant,
   engagement and RoE revision. **R3 tools** require a `strong` approval.
5. **R3 proof (`proof.lab_demo`)**:
   - only loopback URLs, only the lab fixture identified by marker `AegisVulnLab/0.1` and a
     fixed source SHA-256 pinned to `LAB_APP_SHA256` in `aegis/tools_active.py`;
   - params include `finding_id` and `source_sha256`, so the signed action hash binds the
     finding and lab source;
   - runs a fixed harness (XSS canary, secret marker, SQL boolean probe) inside the sandbox,
     returns only a canary/boolean, destroys the sandbox and never returns a secret value;
   - supported rules: `AEGIS-XSS-001`, `AEGIS-SECRET-001`, `AEGIS-SQL-001`; other rules
     return `PROOF_UNAVAILABLE`.
6. **Trusted proof upgrade**: `FindingService.record_proof` re-reads both evidence
   artifacts in the trusted layer and requires two distinct proof actions and two distinct
   actors, `impact_demonstrated: true`, `cleanup: sandbox_destroyed`, matching rule, asset
   and finding, and valid evidence. No caller-supplied proof flag is trusted.

## Consequences and residual risk

- The sandbox shares the host kernel and has no seccomp/AppArmor; kernel exploits remain
  possible. R0/R1 tools still run in-process. Use stronger isolation (VM/gVisor, hardened
  containers) for hostile targets.
- Editing `labs/vulnerable_app/app.py` requires updating `LAB_APP_SHA256`; otherwise proof
  preparation fails closed with `MALFORMED_TARGET` / hash mismatch.
- R3 proof demonstrates impact only in the lab fixture; no real-data or destructive impact
  proof exists.
- `allow_insecure` is not exposed through the CLI or control plane.
