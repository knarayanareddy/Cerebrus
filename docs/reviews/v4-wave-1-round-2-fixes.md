# V4 Wave 1 — Round 2 Findings Fix Record

Date: 2027-01-01. Scope: round-2 critic records on local HEAD `03f9e1be` plus
the round-2 fix changes:

- `docs/reviews/v4-wave-1-round-2-security.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-2-assurance.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-2-product.md` — `CHANGES REQUIRED`

## Fixes applied

- **V4R2-S-1 (High) — same-action taint still promoted static findings.**
  Removed taint-as-second-signal promotion from `aegis/agents.py`: every static
  `code.scan` re-match stays `TRIAGE`/`CORROBORATED` with basis
  `RULE_RECONFIRMED`; it cannot reach `VALIDATED`/`REPRODUCED`. Only independent
  dynamic evidence (such as a fresh `http.observe` action) validates.
  `docs/ARCHITECTURE_V4_ADDENDUM.md` updated. `benchmarks/cases/local_lab.json`
  thresholds changed to the honest validated counts (5 for full web scans, 0
  for source-only), with the proof gate still requiring `REPRODUCED`.
- **V4R2-S-2 / V4R2-A-1 (High) — remediation parsed source/patch in trusted process.**
  `aegis/remediation.py` now uses `sandboxed_scan_text` for old/new source scans
  and runs `_behavior_spec` `ast.parse` inside a disposable read-only no-network
  sandbox child; no trusted-process `scan_text`/`ast.parse` remains.
  `tests/test_parser_isolation.py` asserts remediation has no trusted parser call.
- **V4R2-A-2 (Medium) — static retest confirmed `STILL_REPRODUCIBLE`.**
  `aegis/retest.py` no longer confirms static-only retest probes; an unchanged
  source retest fails closed with `CANNOT_CONFIRM`/`SOURCE_UNCHANGED`. Tests
  updated; remediation/retest fixtures insert a fresh independent verification
  action/evidence where they test dynamic workflows.
- **V4R2-S-3 / V4R2-A-3 (Medium) — migration discovery silently skipped numeric files without marker.**
  `aegis/pgstore.py` now requires a `schema_migrations` version insert for every
  numeric migration, allows only the explicit known-unversioned
  `0005_audit_gaps_append_only.sql`, and fails closed with
  `MIGRATION_VERSION_MISSING` for any other numeric file without a version
  marker. Added fail-closed test in `tests/test_pgstore.py`.
- **V4R2-P-1 (Medium) — docs implied later commits were docs-only.**
  README, `docs/RELEASE.md`, `docs/EVALUATION.md`, `docs/UPSTREAM_MAPPING.md`
  and `docs/PROVENANCE.md` now separate the historical Wave 2 verified snapshot
  (`ae8faad1`/`1f3d3b64`, CI `53143927342`/Security `53143927358`) from V4 code
  changes, which are not covered by that CI snapshot and are tracked in
  `docs/ROADMAP_V4.md` and V4 review records.
- **V4R2-P-2 (Medium) — Wave 3 file ownership had two writers.**
  `docs/EXPERTS_V4.md` now makes Verification Semantics the sole `aegis/tools_active.py`
  writer (Browser & Traffic sends requests via orchestrator), and assigns
  `aegis/static_analysis.py`/`aegis/taint_analysis.py` to Runtime & Crypto in
  Wave 1 with Tooling & Autofix only after handoff via orchestrator.
- **V4R2-S-5 (Low) — hardcoded python path.** `probe_sandbox_isolation` now uses
  `sys.executable`.
- **V4R2-P-3 (Low) — fix-record wording overclaimed closure.**
  `docs/reviews/v4-wave-1-round-1-fixes.md` now states the round-1 remediation
  cap remained open and is fixed here, and keeps the rootless/container/Linux CI
  cap explicitly open.
- **V4R2-P-4 (Low) — roadmap status stale.** `docs/ROADMAP_V4.md` now records
  round-2 fixes applied and round-3 pending.

## Remaining open cap (not fixed here)

- **V4R2-S-4 / V4R2-A-4 (Medium):** rootless Podman/gVisor/container runner
  wiring, AppArmor/SELinux, real Docker/K8s/native-crypto execution and broad
  Linux CI adversarial/escape tests remain open. The new real Linux
  `probe_sandbox_isolation` self-test runs when the host allows it (skips
  honestly otherwise) and focused tests run, but this VM cannot provide Docker,
  Kubernetes, Podman/gVisor or AppArmor/SELinux proof. V4-03 is therefore not
  claimed complete and Wave 1 cannot close on this cap.

## Checks run

- Combined fix-round targeted run:
  `python3 -m unittest tests.test_release_artifacts tests.test_pgstore tests.test_job_fence tests.test_parser_isolation tests.test_v4_runtime_hardening tests.test_remediation tests.test_e2e_remediation tests.test_cli_remediation tests.test_agents tests.test_retest tests.test_e2e tests.test_runner tests.test_benchmark_schema tests.test_benchmark_publish tests.test_proof tests.test_proof_harness tests.test_proof_semantics`
  -> `Ran 250 tests in 238.165s`, `OK (skipped=8)`.
- Separate V4-02 expert run: `Ran 238 tests in 113.949s`, `OK`; follow-up
  `Ran 64 tests in 35.069s`, `OK`.
- Separate runtime/data expert run: `Ran 102 tests in 24.884s`, `OK (skipped=8)`.
- Full suite on the consolidated fix tree was not rerun. Live PostgreSQL,
  rootless/container, AppArmor/SELinux, Docker/K8s and native `cryptography`
  runtime were not verified here.