# V4 Wave 1 — Round 1 Findings Fix Record

Date: 2027-01-01. Scope: round-1 critic records on local base `3ae4344a` plus the
first V4 change set:

- `docs/reviews/v4-wave-1-round-1-security.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-1-assurance.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-1-product.md` — `CHANGES REQUIRED`

Fix round 1 addresses every High and Medium finding and the Low notes that were
closable in the first tree; the High remediation scanner-hook cap remained open
at this record's commit and is fixed in
`docs/reviews/v4-wave-1-round-2-fixes.md`. The rootless/container/Linux CI cap
from V4R1-S-3 remains open and is not claimed complete:

## High findings

- **V4R1-S-1 / V4R1-A-1 (High) — V4-02 static self-match reached VALIDATED/REPRODUCED.**
  Implemented the V4-02 cross-cutting contract: `FindingService.record_static_corroboration`
  keeps a second static `code.scan` match in `TRIAGE`/`RETEST_REQUIRED` with proof
  capped at `CORROBORATED` and basis `RULE_RECONFIRMED`; self-verification,
  reused evidence and discovery-action reuse fail closed. `VerifierAgent` only
  promotes to `VALIDATED` when an independent second signal exists (matching
  source-to-sink taint rule on the same matched line, or dynamic HTTP
  observation). `runner.py` counts corroborated findings for `fail_on`/exit
  while keeping `confirmed_findings` validated-only; `report.py` includes
  corroborated findings with `verified: false`/`corroborated: true`;
  `retest.py` requires the taint second signal; `benchmarks/run_benchmark.py`
  and `benchmarks/cases/local_lab.json` use the honest 13/8 confirmed
  thresholds and keep the proof gate at `REPRODUCED`; tests updated without
  weakening assertions. Contract documented in
  `docs/ARCHITECTURE_V4_ADDENDUM.md`. Static-only rules without a taint/dynamic
  counterpart (`AEGIS-SECRET-001`, `AEGIS-DEBUG-001`, `AEGIS-TAINT-SSRF-001`)
  stay `CORROBORATED` by design.
- **V4R1-S-2 / V4R1-A-2 (High) — R0/R1 parsing ran in the trusted worker.**
  `aegis/tools.py` now runs `code.scan` regex, `ast.parse` and taint analysis in
  a separate sandbox child via `_sandboxed_scan_text()` with only minimal scanner
  modules and the bounded input copied into a disposable read-only working
  directory; `python3 -I -S -B`, `network="none"`, 5 s timeout, 256 MB memory,
  32 PID limit and 2 MB output cap; production fails closed with
  `PARSER_SANDBOX_UNAVAILABLE`, and timeout/crash/invalid output becomes
  `PARSER_TIMEOUT`/`PARSER_SANDBOX_FAILED` without killing the worker.
  `probe_sandbox_isolation()` verifies real isolated execution (copied marker in
  `/work` + EPERM on seccomp-blocked `mount`) and production
  `ensure_sandbox_ready()` runs it, failing closed with
  `SANDBOX_SELFTEST_FAILED`. New `tests/test_parser_isolation.py` proves the
  parent `scan_text` is not called in-process and that timeout/crash/unavailable
  production sandbox fail closed while the worker survives. **Open cap:**
  `aegis/remediation.py` still calls `scan_text`/`ast.parse` on source text in
  the trusted worker (`remediation.py:359,1039,1094`); it needs the same
  sandboxed scanner hook in a follow-up (recorded as remaining work, not
  claimed complete). `source.read` is a bounded raw read/UTF-8 decode, not a
  parser.

## Medium and Low findings

- **V4R1-S-3 (Medium) — sandbox preflight only checked binary presence; no rootless/container/real Linux adversarial proof.**
  `ensure_sandbox_ready()` now probes actual isolated execution and seccomp
  behavior in production and fails closed. K8s worker/controlplane manifests
  disable hostNetwork/hostPID/hostIPC. **Open caps:** rootless Podman/gVisor /
  container runner wiring, AppArmor/SELinux, broad Linux CI adversarial/escape/
  syscall tests and real Docker/K8s/native-crypto execution remain unverified/
  open.
- **V4R1-A-3 / V4R1-P-2 (Medium) — V4-04 lacked fresh-PostgreSQL test and double-applied 0005.**
  `_discover_migrations()` now selects only versioned SQL files that insert into
  `schema_migrations` (so `0005_audit_gaps_append_only.sql` is excluded from the
  ordered loop and applied once by the explicit idempotent guard).
  `tests/test_pgstore.py` adds a fresh-schema PostgreSQL test asserting
  `schema_migrations` has `0001`..`0004`, planner/users tables exist, MFA
  columns exist and the `audit_gaps_immutable` trigger exists; it skips cleanly
  when PostgreSQL is unavailable. `tests/test_job_fence.py` updated to the
  versioned migration list. V4-04 status wording is now "discovery implemented;
  fresh-DB verification pending" (local PG tests skip; CI/PostgreSQL run still
  pending).
- **V4R1-A-4 (Medium) — import-time `NameError` if migrations directory missing.**
  `_MIGRATIONS = _discover_migrations()` now runs after `StoreUnavailable` is
  defined, so a missing directory raises `MIGRATION_DIR_MISSING` instead of
  `NameError`.
- **V4R1-P-1 (Medium) — expert ownership omitted `aegis/worker.py` and conflicted on `aegis/cli.py`.**
  `docs/EXPERTS_V4.md` now lists `aegis/worker.py` and `aegis/cli.py` in the
  Runtime & Crypto row and adds handoff rows for both; later Planner/Delivery
  use of `aegis/cli.py` is explicitly via orchestrator handoff. `aegis/pgstore.py`
  is included in the Data/Control-Plane handoff row.
- **V4R1-P-3 (Low) — README current-status full-suite result was from an older tree.**
  README now labels the `0276f1c9` 1203-test result as historical and states
  that current V4-tree focused checks are in the review/fix records and a full
  suite on the consolidated V4 tree is pending.
- **V4R1-P-4 (Low) — parallel Wave 2 work lacked an explicit exception.**
  `docs/EXPERTS_V4.md` §4 adds the non-overlapping Wave 2 data exception (V4-04
  may start while Wave 1 is open; Wave 2 does not close until Wave 1 closes and
  Wave 2 passes its own critic round); the tracker says "Started in parallel".
- **V4R1-S-4 (Low) — 0005 in versioned loop.** Fixed by the versioned migration
  filter and single explicit 0005 guard application.
- **V4R1-A-5 (Low) — preflight vs actual sandbox check and CLI read-only commands.**
  Production preflight now runs a real self-test; CLI startup preflight remains
  a startup check and development mode is a no-op. This is documented as a
  startup safety check, not proof of every later action; no remote selection of
  insecure mode is added.

## Checks run

- Full Python suite on the pre-fix-round tree: `Ran 1217 tests in 488.483s`,
  one stale expectation (`test_truncation_visibility` expected validated-only
  count), updated to assert reported findings. Fix-round targeted run:
  `python3 -m unittest tests.test_truncation_visibility tests.test_pgstore
  tests.test_job_fence tests.test_parser_isolation
  tests.test_v4_runtime_hardening tests.test_release_artifacts` -> `Ran 112
  tests in 107.230s`, `OK (skipped=8)`. A full-suite rerun on the consolidated
  fix tree was not completed in this session.
- Focused V4-02 suites (fix expert): `Ran 230 tests in 99.611s`, `OK`; proof/
  retest/parser subset `Ran 105 tests in 23.912s`, `OK`.
- Parser-isolation suite (fix expert): `Ran 65 tests in 9.082s`, `OK`; real
  `probe_sandbox_isolation()` returned `(True, 'AEGIS_SANDBOX_OK')` on this VM.
- PostgreSQL discovery tests run locally; live PostgreSQL fresh-DB test skips
  without PostgreSQL/psycopg (not verified here).
- Round-1 Product critic ran `tests.test_release_artifacts` + `tests.test_pgstore`:
  41 tests OK, 7 skipped.

## Not verified here

- Live PostgreSQL fresh-schema test/CI, native `cryptography` runtime, real
  Docker/K8s, rootless Podman/gVisor/AppArmor/SELinux, and external targets.
- Wave 1 is **not closed**: round-2 fresh critics must re-review this fix tree;
  the remediation scanner hook and remaining V4-03 caps stay open.
