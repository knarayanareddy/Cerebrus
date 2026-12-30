# Cerebrus — AEGIS v2 Wave 4 — Round 2 fixes

Date: 2026-12-30. Inputs: `v2-wave-4-round-2-security.md` (`NO FURTHER REQUIRED
CHANGES`, non-blocking low notes only), `v2-wave-4-round-2-assurance.md`
(`CHANGES REQUIRED`), `v2-wave-4-round-2-product.md` (`CHANGES REQUIRED`).

## Assurance

- **ASSUR4R2-1 (Medium) — legacy `proof.harness` compatibility gap and overstated
  fixes record: fixed.** Added frozen fixture
  `tests/fixtures_compat/wave3_proof_harness.json` (pre-Wave-4 payload without
  `contract_version`), a test in `tests/test_compat_upgrade.py` asserting
  `verify_harness_payload()` returns `(False, "PROOF_CONTRACT_VERSION_INVALID")`,
  and deliberate fail-closed tightening policy in `docs/SUPPLY_CHAIN.md` §4 and
  `tests/fixtures_compat/README.md`. Corrected the Round 1 fixes record wording.
- **ASSUR4R2-2 (Medium) — fuzz documented-error classification mismatch and
  overstated fixes record: fixed by narrowing the policy.** Scope/MCP targets fail
  closed by returning values, not documented exceptions; removed the dead
  try/except in `fuzz/run_fuzz.py::_url_scope`, updated `docs/SUPPLY_CHAIN.md` §1
  to state that any uncaught target exception is a crash while `RecursionError`
  from parsed JSON/MCP input is handled as resource-limit exhaustion, and added
  `tests/test_fuzz.py::test_malformed_inputs_fail_closed_without_crash` alongside
  the existing unexpected-`RuntimeError` crash-record test. Corrected the Round 1
  fixes record wording.
- **ASSUR4R2-3 (Low) — MFA confirm/disable replay coverage and sequential error
  wording: fixed.** Added Go test
  `controlplane/internal/api/hardening_test.go::TestMFAConfirmAndDisableReplayIsRejected`:
  replayed confirm returns 409 `MFA_ALREADY_ENABLED` and leaves enabled/step/secret
  unchanged; the atomic `AdvanceUserMFAStep` guard rejects a replayed step;
  replayed disable returns 409 `MFA_NOT_ENABLED` and leaves MFA cleared. Documented
  the sequential 409 behavior (the state guard runs before code verification; a
  same-step race still returns `MFA_CODE_REPLAYED`) and corrected the Round 1
  fixes record.

## Product

- **PROD4R2-1 (Medium) — stale README status/count/link/placeholder: fixed.**
  Corrected "change/scale" to "chaos/scale"; updated the Python test count to the
  final measured run; README Tests command now uses
  `releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json`; created
  `docs/reviews/v2-wave-4-loop-summary.md` so the README/EXPERTS link resolves.
- **PROD4R2-2 (Low) — exact result path/commit/checksum missing in narrative
  docs: fixed.** `docs/EVALUATION.md` and `docs/UPSTREAM_MAPPING.md` now state the
  exact path `releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json`,
  source commit `3872c3bb44269e07f0006b99e4bfe01f73ad271d`, and SHA-256
  `56c2f35e66ffe252b8ece8715d7c5e25ac6c368a0874fd8903a41f12d3045cad`, keeping the
  local-smoke non-comparative cap.
- **PROD4R2-3 (Low) — THREAT_MODEL row 19 retention wording: fixed.** Row 19 now
  says retention tooling is operator-driven (`scripts/retention_job.py`) with no
  built-in scheduler or automatic deletion job, matching `docs/OPERATIONS.md` and
  `docs/RELEASE.md`.

## Verification after Round 2 fixes

After these edits: full Python suite `1081` tests `OK (skipped=32)`; Go `test`,
`vet`, `build`, `-race` pass; Go coverage api 75.1% (min 70%), auth 87.7% (min
80%); benchmark frozen-result `--check` valid; fuzz exit 0; secret scan 0
findings; exception check ok; chaos 7/7; scale exit 0. The frozen result file and
provenance are unchanged (only tests/docs and a fuzz-runner simplification
changed; runner/schema hashes used for the published result are unchanged).
