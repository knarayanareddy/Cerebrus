# V4 Wave 1 — Round 1 Correctness & Assurance Critic

Date: 2027-01-01. Reviewer: fresh independent Correctness & Assurance critic.
Scope: current local working tree at base committed HEAD
`3ae4344a14ea38024f33883cc1947a83ab6d2419` plus uncommitted/untracked changes
(`docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`, README/docs truth updates,
`aegis/{crypto,sandbox,worker,cli}.py`, `deploy/docker/worker.Dockerfile`,
`deploy/k8s/{04-controlplane,05-worker}.yaml`, `tests/test_v4_runtime_hardening.py`,
`aegis/pgstore.py`, `tests/test_pgstore.py`, and
`docs/reviews/v3-wave-2-round-5-product-rerun.md`). The reviewer did not
implement these changes.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Proof/verification correctness | 3/10 | V4-02 is not implemented; static `code.scan` self-match still sets `VALIDATED`/`REPRODUCED`. |
| Evidence and lifecycle integrity | 5/10 | No new evidence-path change landed, but the known proof overstatement remains in the default scan. |
| Test quality and coverage | 6/10 | Focused runtime/migration tests pass, but no fresh-PostgreSQL apply/idempotency test and no parser-isolation/adversarial test exist. |
| Migration correctness | 6/10 | Dynamic discovery now finds `0001`–`0005`, but import-time failure handling and duplicate `0005` application are defective. |
| Honest claims and documentation | 7/10 | Roadmap and status honestly label V4-02 open and live PG unverified; one incomplete acceptance claim remains for V4-04. |
| Regression risk | 7/10 | Existing focused suites pass; the reverted V4-02 change avoids the 21-test breakage. |

## 2. Findings

### V4R1-A-1 — High — V4-02 is still open: static self-match still produces `VALIDATED`/`REPRODUCED`

- **Where:** `aegis/agents.py:1083-1094`; `docs/ROADMAP_V4.md:152-185,661-664`.
- **Evidence:** In `VerifierAgent.run()`, when a fresh `code.scan` of the same
  file returns the same `rule_id` and `sink_fingerprint`, the code calls
  `ctx.findings.transition(..., FindingStatus.VALIDATED.value, proof_level=
  ProofLevel.REPRODUCED.value, verification_evidence_refs=[exec_res.evidence_id])`.
  This is exactly the Review B High finding ("'REPRODUCED' is a self-match, not
  proof") that V4-02 was created to fix. The roadmap status at lines 661-664
  admits V4-02 was reverted after the first attempt broke the
  validated/remediation/benchmark contract, but the end state still violates
  the V4-02 acceptance check at lines 183-184: "Re-running the same static rule
  on the same file cannot produce `VALIDATED` or proof `REPRODUCED`."
- **Why it matters:** A P0 truth-layer item is unfinished, so Wave 1 cannot
  close. Default scans continue to overstate static regex confirmation as
  independent reproduction, which invalidates proof-strength and benchmark
  claims.
- **Required fix:** Complete V4-02 as a cross-cutting contract change, not a
  partial re-labelling: separate static corroboration from dynamic
  reproduction; require new evidence from a different action and proof at least
  `REPRODUCED` before `VALIDATED` (`AGENTS.md` rule 4); update lifecycle,
  runner/report counts/fail-on, benchmark expectations, remediation/retest, and
  tests together; document the contract change. Do not weaken trusted proof
  checks or silently accept unvalidated findings in remediation.
- **Acceptance check:** Re-running the same static rule cannot produce
  `VALIDATED`/`REPRODUCED`; tests prove the lower static label and the
  independent-evidence path; `tests.test_runner*`, `tests.test_e2e*`,
  `tests.test_retest`, `tests.test_release_artifacts`, and proof/findings tests
  all pass under the new contract.

### V4R1-A-2 — High — V4-03 parser isolation and adversarial sandbox acceptance are not implemented

- **Where:** `docs/ROADMAP_V4.md:193-201,220-236`; `aegis/tools.py:268,590,892-913`;
  `aegis/agents.py:706,1059`; `aegis/worker.py:959-967`; `aegis/sandbox.py:100-126`;
  `tests/test_v4_runtime_hardening.py`.
- **Evidence:** The delivered runtime work adds startup preflight
  (`ensure_native_crypto_ready()` / `ensure_sandbox_ready()`) and K8s network
  flags, but `source.read` and `code.scan` handlers still run in the trusted
  Python process (`aegis/tools.py` `_source_read`/`_code_scan`), and
  `VerifierAgent` still calls `code.scan` in-process. No parser crash/resource
  isolation exists, and no test proves an untrusted parser crash or resource
  exhaustion cannot terminate the worker. Rootless Podman/gVisor/container
  runner wiring is also absent; preflight only checks platform, `unshare`
  presence and `seccomp_available()`, not that user namespaces or seccomp
  installation actually work. The focused new tests only assert manifest
  strings and preflight error codes.
- **Why it matters:** Review B High "Weak isolation for the untrusted code
  path" and Review C High "Weak isolation for tool execution" remain open.
  The V4-03 acceptance checks explicitly require isolated R0/R1 parsing,
  fail-closed rootless/container behavior and adversarial Linux tests.
- **Required fix:** Move R0/R1 source parsing/AST/regex scanning of untrusted
  repositories into a read-only, no-network OS sandbox worker (or a stronger
  container runner) with explicit fail-closed errors; preserve tool APIs and
  evidence; wire strong isolation for shipped callers; add adversarial tests
  for parser crash/exhaustion, blocked syscalls/escape attempts and sandbox
  fail-closed behavior, runnable on Linux CI.
- **Acceptance check:** A parser crash or exhausting input cannot terminate the
  worker process; no untrusted R0/R1 parsing runs in the trusted process;
  Linux CI proves seccomp/rootless fail-closed behavior and cleanup.

### V4R1-A-3 — High — V4-04 acceptance is not proven and migration re-run double-applies 0005

- **Where:** `aegis/pgstore.py:64-65,263-318`; `tests/test_pgstore.py:55-70`;
  `docs/ROADMAP_V4.md:253-270`.
- **Evidence:** `_discover_migrations()` returns all five files, including
  `0005_audit_gaps_append_only.sql`, but `0005` never inserts a row into
  `schema_migrations` (by its own comment and SQL). Therefore the loop at
  `aegis/pgstore.py:278-294` sees `applied = False` for `0005` on every fresh
  `PostgresStore` connection and executes its DDL; then lines 316-318 execute
  the same `0005` file a second time in the same `_ensure_schema()` call. This
  contradicts the V4-04 acceptance wording "applies all sorted migrations
  `0001`..`0005`" / idempotent re-run ledger and can cause unnecessary DDL and
  trigger drop/recreate lock churn on multi-process startup. Tests only call
  `_discover_migrations()` and never exercise a real `_ensure_schema()` on a
  fresh PostgreSQL database. All 7 PostgreSQL tests are skipped in this VM
  (`Ran 2 tests ... OK (skipped=7)`).
- **Why it matters:** The Python standalone migration drift was the High
  Review A `DEF-01` finding. Discovery alone does not prove that a fresh
  Python worker creates `planner_*`, MFA columns and audit-gap triggers, or
  that repeated initialization is safe.
- **Required fix:** Apply `0005` exactly once (either give it a recorded
  version and remove the separate unconditional block, or exclude
  non-versioned files from the versioned loop and keep one explicit apply);
  remove the fragile length-only check at lines 269-270; add a
  fresh-PostgreSQL integration test that instantiates `PostgresStore` against
  an empty database, asserts `schema_migrations` versions/ledger, checks
  planner/identity/audit-gap objects, and runs initialization twice
  idempotently. Run it in CI PostgreSQL and record evidence.
- **Acceptance check:** Fresh-database Python initialization applies all
  migrations in sorted order exactly once, re-run is idempotent and passes
  tests on real PostgreSQL; no unverified "live PG skipped" claim is treated as
  closed.

### V4R1-A-4 — Medium — Import-time migration discovery references `StoreUnavailable` before it is defined

- **Where:** `aegis/pgstore.py:42-64,71-76`; `tests/test_pgstore.py:67-70`.
- **Evidence:** Line 64 executes `_MIGRATIONS = _discover_migrations()` at
  module import. `_discover_migrations()` raises `StoreUnavailable` at lines 51
  and 60, but `class StoreUnavailable` is defined later at line 71. If the
  package is installed or deployed without `migrations/`, importing
  `aegis.pgstore` fails with a `NameError` (class not defined) during module
  import instead of the intended fail-closed `StoreUnavailable`. The new test
  only calls `_discover_migrations(missing_dir)` after the module has imported,
  so it does not catch this path.
- **Why it matters:** Missing migration data in a release/package must fail
  closed with a clear `MIGRATION_DIR_MISSING` error, not an internal
  `NameError` that can be misclassified or hide the actual packaging defect.
- **Required fix:** Define exception classes before module-level discovery, or
  make discovery lazy (and cached) inside `PostgresStore`/`_ensure_schema()`
  after exception definitions; add a test that simulates missing migrations
  during import/lazy initialization and asserts `StoreUnavailable` with
  `MIGRATION_DIR_MISSING`.
- **Acceptance check:** A package without `migrations/` raises the documented
  fail-closed error code, not `NameError`; the regression test covers the
  import/lazy path.

### V4R1-A-5 — Low — Runtime preflight does not verify sandbox usability and runs for non-sandbox commands

- **Where:** `aegis/sandbox.py:100-126`; `aegis/cli.py:1525-1532`;
  `aegis/worker.py:959-967`; `tests/test_v4_runtime_hardening.py:52-93`.
- **Evidence:** `ensure_sandbox_ready()` checks `platform.system()`, existence of
  `unshare` and `seccomp_available()`, but never confirms that `unshare` user
  namespaces or installing the seccomp filter actually work. Also
  `cli.main()` runs this preflight for every command (including `view` and
  evidence verification) when `AEGIS_SANDBOX_MODE=production`, so a host that
  only reads existing evidence fails on a missing `unshare`/seccomp facility it
  would not use. Tests mock these checks and do not execute the real sandbox.
- **Why it matters:** Preflight can pass while R2/R3 execution later fails, or
  can block non-execution operator commands in production; tests give a false
  sense of Linux sandbox readiness.
- **Required fix:** Add a probe/verification path (e.g., a bounded self-test or
  documented CI job) that exercises `unshare`/namespace and seccomp filter
  setup, and scope the sandbox preflight to commands/paths that actually need
  R2/R3 sandboxing (or document why global fail-closed is intended). Add tests
  for real/failure behavior where Linux allows.
- **Acceptance check:** Production preflight failure modes are tested against
  actual process capabilities in Linux CI; read-only CLI commands are either
  allowed without a sandbox or explicitly documented as requiring full
  production sandbox readiness.

## 3. What was NOT verified

- PostgreSQL is not available in this VM; `tests.test_pgstore` skipped all 7
  database tests. The fresh-database migration apply, `0003` planner tables,
  `0004` MFA columns, `0005` trigger idempotency and concurrent advisory-lock
  behavior were not executed.
- No real Linux seccomp/unshare/rootless Podman/gVisor or container run was
  performed; all sandbox preflight tests use mocks. `cryptography` native
  backend is absent locally, so successful production-native preflight was
  only mocked.
- Full Python suite was not completed by this critic; focused commands run:
  `python3 -m unittest tests.test_v4_runtime_hardening tests.test_pgstore
  tests.test_crypto tests.test_crypto_native tests.test_sandbox tests.test_worker
  tests.test_release_artifacts` → `Ran 122 tests in 16.524s`, `OK (skipped=9)`;
  `python3 -m unittest tests.test_runner tests.test_e2e tests.test_sandbox` →
  `Ran 53 tests in 3.772s`, `OK`.
- No runtime/performance probes, CI workflows, Docker/K8s runtime, browser,
  external provider or real target were run.
- V4-02 cross-cutting remediation/benchmark behavior under a new static
  corroboration contract was not tested because that change was reverted.

## 4. Verdict

CHANGES REQUIRED
