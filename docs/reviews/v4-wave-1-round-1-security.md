# V4 Round 1 — Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent Security Architecture critic (did
not implement these changes). Scope: local working tree on top of committed
HEAD `3ae4344a` (branch `freebuff/186f5358ba4d2835c4843a04`), including
`docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`,
`docs/reviews/v3-wave-2-round-5-product-rerun.md`, README/docs truth updates,
`aegis/crypto.py`, `aegis/sandbox.py`, `aegis/worker.py`, `aegis/cli.py`,
`deploy/docker/worker.Dockerfile`, `deploy/k8s/{04-controlplane,05-worker}.yaml`,
`tests/test_v4_runtime_hardening.py`, and `aegis/pgstore.py` + `tests/test_pgstore.py`
dynamic migration discovery. V4-02 static-corroboration changes were attempted
and reverted; they are not in this tree and V4-02 is not implemented.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Proof and verification trust boundary | 4/10 | V4-02 is not implemented: `VerifierAgent` still labels a second static `code.scan` match as `VALIDATED`/`REPRODUCED`, so static regex self-match still produces proof-level claims. |
| Native crypto preflight and production default | 7/10 | Strict `AEGIS_REQUIRE_NATIVE_CRYPTO` parsing and startup fail-closed checks are added; image pins and import check exist; native runtime execution is unverified locally and no runtime package version check exists. |
| Sandbox and isolation default | 4/10 | Production startup preflight and K8s host-namespace hardening are added, but R0/R1 untrusted parsing still runs in-process and rootless/container isolation is still unwired/unverified. |
| Data and migrations | 7/10 | Python now discovers all sorted `migrations/*.sql` (including 0003/0004) and fails closed on missing directory; live PostgreSQL was not run in this VM. |
| Secrets and configuration | 8/10 | No secret handling or logging change; production config and K8s manifests remain fail-closed; no secret material added. |
| Docs, claims and threat-model consistency | 8/10 | Current status table labels V4-02 open and keeps isolation/crypto caps honest; no production-ready or parity claim. |
| V4 roadmap/panel security coverage | 8/10 | Ordering puts proof truth and security foundations first; all three review sources map to V4 items with file/acceptance checks. |

## 2. Findings

### V4R1-S-1 — High — V4-02 is not implemented: static regex self-match still reaches VALIDATED/REPRODUCED

- **Where:** `aegis/agents.py:1087-1090` and `aegis/agents.py:1131-1134`
  (VerifierAgent transitions to `FindingStatus.VALIDATED` with
  `proof_level=ProofLevel.REPRODUCED` after re-running `code.scan` on the same
  rule/sink); `docs/ROADMAP_V4.md:661-665` (states V4-02 was reverted and keeps
  Wave 1 open).
- **Evidence:** `grep -n "FindingStatus.VALIDATED.value\|proof_level=ProofLevel.REPRODUCED.value" aegis/agents.py`
  shows the static verification path still sets `VALIDATED` and `REPRODUCED`.
  The V4-02 attempt was reverted because it broke runner/remediation/benchmark
  expectations; the current tree therefore still has the Review B High finding
  ("`REPRODUCED` is a self-match, not proof") and does not meet AGENTS.md rule 4
  proof semantics for static findings.
- **Why it matters:** A regex re-match by the same verifier path is not dynamic
  reproduction. Treating it as `REPRODUCED` overstates evidence, lets static
  findings enter `VALIDATED`, and weakens the evidence-before-severity trust
  spine that the product claims as its main advantage.
- **Required fix:** Complete V4-02 as a cross-cutting contract change: label
  static reconfirmation explicitly lower (for example `RULE_RECONFIRMED` /
  `CORROBORATED`) and do not set `VALIDATED`/`REPRODUCED` from a same-rule
  static self-match; add an independent second evidence source (source-to-sink
  taint flow or a loopback dynamic oracle) before `VALIDATED`; update runner,
  report, remediation, retest and benchmark contracts/tests coherently rather
  than leaving the tree broken; document any trust-semantics change in the
  addendum/ADR.
- **Acceptance check:** A static-only same-rule re-match cannot produce
  `VALIDATED` or proof `REPRODUCED`; tests prove the lower label and the
  independent path; `record_proof` two-actor/two-action checks are unchanged;
  the full Python suite passes.

### V4R1-S-2 — High — R0/R1 untrusted parsing still runs in the trusted worker process

- **Where:** `aegis/static_analysis.py:194-212` (`scan_python_ast` calls
  `ast.parse` in-process); `aegis/tools.py:590` (`_code_scan`); callers in
  `aegis/runner.py` and `aegis/agents.py:706`, `aegis/agents.py:1059`; README
  status row acknowledges "R0/R1 parsing still runs in-process" and
  `docs/ROADMAP_V4.md` V4-03 lists parser isolation as required work.
- **Evidence:** No sandbox wrapper exists around `source.read`/`code.scan`
  parsing; the new runtime preflight only gates `worker.main`/CLI startup and
  the R2/R3 sandbox path. A malicious repository can still hit regex/AST
  parsing directly in the trusted worker process.
- **Why it matters:** Untrusted repository content can cause parser crashes,
  CPU/memory exhaustion or interpreter-level resource failure in the trusted
  worker, violating the isolation boundary. Review B and Review C both rated
  this High; V4-03 acceptance ("a parser crash or resource exhaustion cannot
  take down the worker process; no untrusted R0/R1 parsing runs in the trusted
  process") is unmet.
- **Required fix:** Move R0/R1 `source.read`/`code.scan`/`ast.parse` scanning
  into a read-only, no-network OS sandbox entrypoint (or separate sandboxed
  scanner worker), with bounded input/output, timeout, cleanup and fail-closed
  behavior; keep existing tool APIs and evidence flow.
- **Acceptance check:** A crash or resource-exhaustion input to the scanner
  cannot terminate the worker process; an isolation test proves scanning runs
  outside the trusted process; existing scan/coverage tests pass.

### V4R1-S-3 — Medium — Production sandbox preflight checks binary availability, not actual isolation enforcement; rootless/container path and Linux adversarial tests are still missing

- **Where:** `aegis/sandbox.py:100-126` (`ensure_sandbox_ready` checks
  `platform.system()`, `shutil.which("unshare")`, `seccomp_available()` only);
  `aegis/sandbox.py:632-635` (`run_sandboxed` checks `unshare` then runs);
  `docs/ROADMAP_V4.md` V4-03 acceptance requires Linux CI seccomp/rootless
  fail-closed behavior and blocked-syscall proof.
- **Evidence:** `tests/test_v4_runtime_hardening.py` mocks `platform.system`,
  `shutil.which` and `seccomp_available` for the startup checks; no real Linux
  CI test in this change exercises `unshare -Urm` under the non-root uid 10001
  container/K8s `RuntimeDefault` seccomp profile or proves blocked syscalls.
  The rootless Podman/gVisor/container runner is still an unwired library
  helper, and AppArmor/SELinux are absent. K8s now sets `hostNetwork/PID/IPC:
  false` and `RuntimeDefault`, which is good hardening, but the production
  startup can pass before the first sandbox action then find namespaces
  unavailable at runtime (fail closed per action, not proven at startup).
- **Why it matters:** The acceptance check for V4-03 is not met; relying only
  on a binary check can let a misconfigured production deployment start with
  an unverified isolation path, and unverified seccomp enforcement leaves the
  escape/resource-exhaustion surface unproven. This is not a policy bypass
  (runtime failures still deny), but it is a material gap in the production
  security claim and requires CI proof.
- **Required fix:** Probe actual unshare/user-namespace and seccomp behavior in
  `ensure_sandbox_ready` or in a preflight self-test; wire/document the
  rootless Podman/gVisor/container runner as the production path where
  available; add real Linux CI adversarial tests for blocked syscalls, escape
  attempts, secret reads, DNS rebinding and resource exhaustion.
- **Acceptance check:** Real Linux CI runs the sandbox preflight and adversarial
  tests, proves blocked syscalls/cleanup, and a deployment cannot pass startup
  with a production mode whose namespaces/seccomp cannot actually execute.

### V4R1-S-4 — Low — Dynamic migration discovery applies `0005_audit_gaps_append_only.sql` through the versioned loop without recording a schema_migrations row

- **Where:** `aegis/pgstore.py:_discover_migrations` discovers every
  `NNNN_*.sql` including 0005, while `migrations/0005_audit_gaps_append_only.sql`
  states it deliberately leaves `schema_migrations` unchanged; `_ensure_schema`
  then also applies `_AUDIT_GAP_MIGRATION` separately.
- **Evidence:** `python3 -m unittest tests.test_pgstore` passes 2 discovery
  tests, 7 skipped without PostgreSQL. On a fresh PostgreSQL instance, 0005
  statements are executed in the loop and again in the append-only guard block;
  both are idempotent today, so this is a maintainability/Low note, not a
  bypass. Keep the duplicate/unversioned migration explicit or exclude it from
  the versioned loop so future migrations cannot accidentally rely on unrecorded
  application order.
- **Required fix (optional):** Skip non-versioned migration files in discovery
  (or add a schema_migrations row/contract) and keep a fresh-DB test that
  asserts expected tables/triggers including planner, identity and audit-gap.
- **Acceptance check:** Fresh PostgreSQL applies 0001–0004 versioned migrations
  plus the 0005 trigger idempotently once; no unrecorded file is silently
  forced into the ordered migration contract.

## 3. What was NOT verified

- Linux real `unshare -Urm`, seccomp blocked-syscall profiling, rootless
  Podman/gVisor and AppArmor/SELinux behavior were not run in this VM.
- Native `cryptography` operations were not executed here (`cryptography` is
  absent); tests mock availability. Docker image build/run and K8s deployment
  were not run.
- Live PostgreSQL migration application and Python worker tests were skipped
  here (`test_pgstore`: 7 skipped, 2 discovery tests passed).
- Full Python suite was not completed by this critic during review; focused
  run `python3 -m unittest tests.test_v4_runtime_hardening tests.test_pgstore
  tests.test_release_artifacts` -> `Ran 49 tests in 11.208s`, `OK (skipped=7)`.
- V4-02 cleanup contract changes to runner/remediation/retest/benchmarks were
  not present to review because the attempted change was reverted.

## 4. Verdict

CHANGES REQUIRED
