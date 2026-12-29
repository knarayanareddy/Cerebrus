# Round 2 — Correctness & Assurance re-review (AEGIS v0.1)

Reviewer: Correctness & Assurance Reviewer (original expert panel), round 2 re-review
Date: 2026-12-28
Scope: `docs/reviews/round-1-assurance.md`, `docs/reviews/fix-round-1-brief.md`, `docs/reviews/fix-round-1.md`, and the changed code/tests (`aegis/runner.py`, `report.py`, `findings.py`, `coverage.py`, `agents.py`, `tools.py`, `tests/test_{runner,e2e,report,coverage,findings,tools,agents}.py`).
Methods: code reading, full suite (`python3 -m unittest discover -s tests -t .` -> 353 tests, OK, 91 s), focused suites (`tests.test_report tests.test_coverage tests.test_tools tests.test_e2e` -> 49 tests, OK), and an independent probe script against the real lab server on loopback with one shared SQLite store and three runs.

## 1. Rating and verdict

**Rating: 9 / 10.**

**Verdict: NO FURTHER REQUIRED CHANGES.**

All round-1 items R1A-1 to R1A-7 are verified fixed in the actual code and by independent execution. I found no new blocker, high, or medium issue. The notes below are optional follow-ups for v0.2.

## 2. Verification of round-1 findings

### R1A-1 — HIGH — second run `EVIDENCE_INVALID` and partial outputs: FIXED

- `aegis/runner.py::_run_evidence_artifacts` now collects only evidence whose `source.action_id` belongs to an action of this run's objectives, plus refs of this run's findings that verify against the current evidence store. Earlier runs' artifacts in another store root are ignored.
- `_write_outputs` stages `report.md`, `findings.json`, `findings.sarif` and `evidence-bundle/` in `out_dir/.staging-<run>-<pid>` and publishes them with `os.replace` only after `export_bundle` succeeds. On failure it removes the staging dir, writes a `run-manifest.json` with `status=FAILED`, `exit_code=1` and the error, and raises `OutputWriteError` (exit 1).
- Independent probe (one store, `out1`, `out2`, `out3`): BUNDLE1 valid/signed/23 files, BUNDLE2 valid/signed/10 files, BUNDLE3 valid/signed/19 files. `tests.test_runner::test_two_runs_shared_store_different_out_dirs_bundles_verify` passes.

### R1A-2 — HIGH — prior-run findings counted as current confirmed results: FIXED

- `aegis/report.py::finding_belongs_to_run` / `split_run_findings`: a finding belongs to a run when `discovered_run_id`, `validated_run_id`, `retest_run_id`, or any history entry `run_id` equals the run id. Exit code, confirmed counts, SARIF, `RunResult.finding_ids` and the executive summary use only this run's findings in `CONFIRMED_STATUSES`; `findings.json` and the manifest carry `carried_over`; `report.md` has a separate "Carried over from earlier runs" section.
- `aegis/agents.py::VerifierAgent` re-verifies findings rediscovered in the current run (history `rediscovered` with `run_id == ctx.run_id`): VALIDATED/FIX_READY/FIXED first move to `RETEST_REQUIRED` (reason `REDISCOVERED_IN_NEW_RUN`), then pass independent re-derivation; only findings created or rediscovered in this run are validated.
- `aegis/findings.py` `RETEST_REQUIRED -> VALIDATED` now requires non-empty independent verification evidence (`VALIDATION_EVIDENCE_REQUIRED`, `VALIDATION_EVIDENCE_NOT_INDEPENDENT`, `VALIDATION_ACTION_NOT_INDEPENDENT`), appends it, and sets `validated_run_id`/`validated_by`. Test `tests.test_findings::test_retest_required_to_validated_requires_run` covers this.
- Independent probe: run 2 on clean source (shared store) -> `COMPLETED`, exit `0`, confirmed `0`, own findings `0`, `carried_over` `12`, SARIF results `0`. Run 3 on vulnerable source -> exit `2`, confirmed `7` (source rules), carried `5` (HTTP findings from run 1 not re-observed because run 3 had no URL), every run-3 finding `VALIDATED` with `validated_run_id == run_three_vuln`, non-empty `verification_evidence_refs`, distinct non-empty verification action ids.

### R1A-3 — MEDIUM — tenant scoping in report and coverage: FIXED

- `aegis/coverage.py`: `entry_id` includes tenant (`engagement:tenant:asset:direction`); `entries`, `summary`, `unaccounted` filter by `tenant_id` (default `"default"` keeps callers compatible); runner passes its tenant to `record`, `entries`, `summary`, `unaccounted` and direct `entry_id` lookups.
- `aegis/report.py`: `build_report_md` accepts `tenant_id` and filters `store.list("findings", ..., tenant_id=...)`; runner passes its tenant. Probe: two tenants writing the same (engagement, asset, direction) keep separate coverage rows (`t1 -> n1`, `t2 -> n2`). `tests.test_report::test_report_filters_by_tenant` and `tests.test_coverage::test_tenants_are_isolated` pass.

### R1A-4 — MEDIUM — `AEGIS-XSS-001` helper-definition false positive: FIXED

- `aegis/tools.py` ignores `def`/`class`/import/from-import lines, comments (`#`, `//`, `*`), calls with only string-literal arguments, and `innerHTML = <string literal>`.
- Probe run on the lab: the only `AEGIS-XSS-001` finding is line 55 `return render_template_string(TEMPLATE, q=q)` (VALIDATED). The helper `def` line 47 is no longer flagged. Lab confirmed count is now 12 (was 13). `tests.test_tools::test_xss_rule_ignores_definitions_imports_comments_and_literal_only_calls` passes with 10 negatives and 4 positives.

### R1A-5 — LOW — FIXED retest evidence action independence: FIXED

- `findings._check_fixed` rejects retest artifacts with an empty `source.action_id` or one matching a discovery action (`VALIDATION_ACTION_NOT_INDEPENDENT`); `retest_environment_digest` stores the actually compared digest. Tests `test_retest_evidence_reusing_discovery_action_rejected` and `test_retest_evidence_without_action_id_rejected` pass.

### R1A-6 — LOW — coverage message and SARIF property: FIXED

- Empty manifest probe: "fully accounted for the expected" is absent; "No expected coverage recorded for this run." is present. SARIF `properties.verified` derives from `status in CONFIRMED_STATUSES`. README states schema checks are structural (parse + required fields), not full JSON-Schema validation in CI. `tests.test_report::test_empty_expected_coverage_is_not_reported_as_accounted` passes.

### R1A-7 — LOW — misleading test name: FIXED

- `tests.test_e2e::E2EValidationTests::test_fail_on_high_exits_2_critical_exits_0` now asserts both `high -> 2` and `critical -> 0` with confirmed findings > 0.

## 3. Regression checks

- Full suite: 353 tests, OK. Focused suites: 49 tests, OK.
- Exit precedence, resume provenance (`ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED`), denied-run-id guard, approval scoping, run-scoped bundle, labelled-carried-over output and manifest fields are covered by the passing suite and by my probe (bundles verify with key and signature; escape/quarantine behaviour unchanged).
- Manifest, findings JSON and SARIF structure remain internally consistent in runs 1–3 (counts, carried_over, coverage, expected_coverage present; SARIF results = 0 for clean run 2).

## 4. Optional notes for v0.2 (not required)

1. Verification evidence is shared per file/URL inside a run: 7 run-3 findings were validated through 2 verification actions (one `code.scan` per file, one `http.observe`), because the verifier re-scans once and reuses the fresh evidence for all findings from that file. The evidence is still fresh, independent and from a different action than discovery; if per-finding actions are wanted later, the supervisor duplicate cap needs a parameter or an exemption for verifier actions.
2. `tests/test_e2e.py` checks the planted rules are present but does not pin the exact confirmed count (12). Pinning it would catch any future rule false positive automatically; the probe in this review recorded the expected value.
3. `_write_outputs` stages inside `out_dir`; a crash between the `os.replace` calls for report files and the bundle could leave mixed artefacts from two runs in the same directory. A single directory swap or a `published` marker checked by the viewer would close that small window.
