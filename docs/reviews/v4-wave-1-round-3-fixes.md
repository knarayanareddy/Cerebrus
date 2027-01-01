# V4 Wave 1 — Round 3 Findings Fix Record

Date: 2027-01-01. Scope: round-3 critic records on local HEAD `4786246d` plus
round-3 fixes:

- `docs/reviews/v4-wave-1-round-3-security.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-3-assurance.md` — `CHANGES REQUIRED`
- `docs/reviews/v4-wave-1-round-3-product.md` — `CHANGES REQUIRED`

## Fixes applied

- **V4R3-S-1 / V4R3-A-1 (High) — changed source with remaining static hit could become FIXED.**
  `aegis/retest.py` now returns `static_matched` from `_fresh_probe` and, when a
  changed source tree still contains the same static rule/sink hit, fails
  closed with `CANNOT_CONFIRM`/`STATIC_HIT_REMAINS` instead of marking `FIXED`.
  `tests/test_retest.py` adds a changed-source regression test and updates the
  unchanged-source test to the new `STATIC_HIT_REMAINS` reason.
- **V4R3-S-2 (Medium) — real Linux sandbox test skipped on probe `SANDBOX_` failure.**
  `tests/test_v4_runtime_hardening.py` now skips only when the platform/tools
  are unavailable; a probe failure on a supported Linux host fails the test.
- **V4R3-A-2 (Medium) — no remediation sandbox timeout/crash regression test.**
  `tests/test_parser_isolation.py` adds `_behavior_spec` production
  timeout/crash/unavailable tests asserting `PARSER_TIMEOUT` /
  `PARSER_SANDBOX_UNAVAILABLE` fail-closed behavior.
- **V4R3-P-1 (Medium) — expert panel omitted Wave 1 writers for changed files.**
  `docs/EXPERTS_V4.md` adds handoff rows for `aegis/report.py`,
  `aegis/retest.py`, `aegis/remediation.py`,
  `benchmarks/run_benchmark.py` and `benchmarks/cases/local_lab.json`, naming
  the Wave 1 writer and the later-wave expert only via orchestrator handoff.
- **V4R3-S-4 / V4R3-A-3 / V4R3-P-2 (Low) — stray tool-call markup in fix record.**
  Removed from `docs/reviews/v4-wave-1-round-2-fixes.md`.

## Remaining open cap (not fixed)

- **V4R3-S-3 / V4R3-A-4 (Medium):** rootless Podman/gVisor/container runner
  wiring, AppArmor/SELinux, real Docker/K8s/native-crypto execution and broad
  Linux CI adversarial/escape proof remain open. This VM cannot provide that
  proof, so V4-03 is not complete, Wave 1 cannot close, and no production-ready
  or "better than all four references" claim is made. Waves 2–5 remain
  unfinished except the V4-04 migration work started in parallel.

## Checks run

- `python3 -m unittest tests.test_retest tests.test_parser_isolation tests.test_v4_runtime_hardening tests.test_release_artifacts tests.test_pgstore`
  -> `Ran 65 tests in 40.125s`, `OK (skipped=7)`.
- Earlier combined round-2 targeted run: `Ran 250 tests in 238.165s`,
  `OK (skipped=8)`.
- Full suite on the consolidated tree was not rerun. Live PostgreSQL,
  rootless/container/AppArmor/SELinux, Docker/K8s and native crypto runtime were
  not verified here.
