# Round 1 — Correctness & Assurance CODE review

Reviewer: Correctness & Assurance Reviewer (original expert panel)
Scope reviewed: `aegis/findings.py`, `evidence.py`, `coverage.py`, `report.py`, `runner.py`, `supervisor.py`, `broker.py`, `agents.py`, `policy.py`, `store.py`, `cli.py`, `tools.py`, `viewer.py`, the test suite, and `docs/ARCHITECTURE_MVP_ADDENDUM.md`.
Date: 2026-12-28

## 1. Rating and verdict

**Rating: 7 / 10 — FIX REQUIRED.**

The single-run vertical slice is real and mostly faithful to the addendum. The full unittest suite passes (333 tests, ~142 s). The lab e2e produces 13 independently validated findings with separate verification action ids, verified evidence hashes, valid signed bundles, no secret leakage, and correct exit codes for the single-run paths I re-checked (exit 2 with findings, exit 0 with `--fail-on critical`, exit 6 for blocked coverage, exit 7/4 for pause/cancel, exit 3 for out-of-scope or tampered RoE, exit 5 for bad input).

What blocks acceptance: using the documented shared-store mode for a second run in the same engagement is broken. A new run exports evidence from earlier runs and fails with `EVIDENCE_INVALID` when the out dir changes, and a second run against a **clean** codebase still reports the first run's 8 validated findings as confirmed and exits 2. Report and coverage code also ignore the tenant filter that the rest of the store layer enforces. There is one systematic static-rule false positive in the lab fixture. These are fixable in one round.

## 2. Findings

### R1A-1 — HIGH — Second run in the same engagement/store fails with `EVIDENCE_INVALID` and leaves partial outputs

Evidence:
- Code: `aegis/runner.py` `_write_outputs()` (around lines 405–455) gathers **all** evidence for the engagement (`store.list("evidence", engagement_id=..., tenant_id=...)`) and calls `evidence_store.export_bundle(...)` on the new out dir's evidence store. It also writes `report.md`, `findings.json`, `findings.sarif` **before** the export, and the run record/manifest is written only in `_finalize()` after `_write_outputs()` returns.
- Reproduction (rounded values): run 1 in `out/` with `store_path=shared.db` → exit 2, COMPLETED. Run 2, same RoE and store, new `out2/`:
  `run2 new outdir: 1 FAILED error: EvidenceIntegrityError: EVIDENCE_INVALID: ev_... files: ['evidence-bundle', 'evidence-store', 'findings.json', 'findings.sarif', 'report.md']`
  (also observed once when re-running in the *same* out dir after a prior failed run: exit 1, FAILED).

Impact: the documented `--store` flag cannot support a second run into a new out dir. A failed run leaves stale/partial report artefacts and no matching manifest, so the output directory no longer describes one run.

Required fix:
1. Scope the bundle (and report/JSON/SARIF finding list) to the current run, or export only artifacts whose blobs exist in the current evidence store; never fail the whole run because an earlier run's evidence lives in a different store root. Prefer run-scoped reports (see R1A-2) and an explicit `engagement-bundle` option for the union.
2. Write report artefacts only after bundle export succeeds, and write a manifest with `status=FAILED`/`exit_code=1` and the error when `_write_outputs` fails, or write all artefacts to a temp dir and atomically publish them.
3. Add a regression test: two sequential runs, same store, different out dirs → both complete and both bundles verify.

### R1A-2 — HIGH — A new run reports earlier runs' validated findings as its own confirmed results (clean code still exits 2)

Evidence:
- Code: `aegis/runner.py` lines ~800–815: `findings = findings_service.list(roe.engagement_id, tenant)` returns **every** finding of the engagement, regardless of `discovered_run_id` / `validated_run_id` / `retest_run_id`. `_write_outputs()` uses the same list. `VerifierAgent` only processes `DRAFT` findings, so a finding validated in run 1 is never re-derived in run 2; rediscovery of a `VALIDATED` finding keeps the old status and old `validated_run_id`.
- Reproduction (`source`-only RoE, same store and out dir):
  run 1 on `labs/vulnerable_app` → `exit 2 COMPLETED confirmed 8`.
  run 2 on a clean directory containing only `app.py = "print('hello')"` with a new run id →
  `run2 clean (new run id): 2 COMPLETED 8 error: None`.
  `findings.json` from run 2 lists the 8 run-1 findings; the only `validated_run_id` present is run 1's.
- Also seen: run 3 in the multi-run script wrote `findings.json` with 13 VALIDATED findings whose `validated_run_id` belonged to run 1 while the manifest run_id was run 3 (manifest stale from run 1 after the export failure in R1A-1).

Impact: violates "a model claim is not a finding verification" in the multi-run path: run 2 neither observed nor verified these conditions, yet reports them as confirmed and fails CI. Gate G9/G7 promise–reality gap.

Required fix:
- Decide and enforce run scoping. Recommended for v0.1: a run's confirmed findings, counts, SARIF, exit code, and report only include findings that were **rediscovered in this run** (dedup merge on a new observation) or validated in this run; findings from earlier runs are listed separately as "carried over from earlier runs" with their `validated_run_id`, and do not affect this run's exit code. If rediscovered, re-verify the condition in the current run (move the existing finding to `RETEST_REQUIRED`/`TRIAGE` or record a fresh verification) instead of keeping the old VALIDATED status silently.
- Manifest/report must state the run scope and list carried-over findings separately with their validation run id.
- Add regression tests: second run on clean source with shared store → findings from run 1 not counted as confirmed for run 2 (exit 0 if run 2 is complete and clean), report shows them as carried-over or omits them per the chosen rule; second run that rediscovers a finding re-verifies it with evidence from run 2.

### R1A-3 — MEDIUM — Tenant scoping is missing in report builder and coverage ledger

Evidence:
- Code: `aegis/report.py` `build_report_md()` line ~250 uses `store.list("findings", engagement_id=engagement_id)` without `tenant_id`. `aegis/coverage.py` `entry_id()` is `f"{engagement_id}:{asset}:{direction}"` (no tenant), and `summary()/entries()` filter by engagement only.
- Reproduction script (two tenants `t1`,`t2` sharing one engagement id `eng_same` in one store): `REPORT has t1 title: True | has t2 title: True`; tenant-filtered `findings_service.list("eng_same","t1")` returns 1; after `CoverageLedger.record(... tenant_id="t1")` then `record(... tenant_id="t2")`, the stored entry is `tenant_id=t2 state=blocked`.
- Note: `FindingService.list`, `create_finding`, transition checks, evidence export and `_write_outputs()` counts DO filter by tenant, so the report contents and manifest counts can disagree when two tenants share an engagement id.

Impact: breaks the addendum's "`list(engagement_id, tenant_id)` must filter both" tenant boundary on the report surface and allows coverage overwrite across tenants.

Required fix: pass `tenant_id` into `build_report_md` (runner already has it) and filter the query; include `tenant_id` in the coverage entry id (or store-key it per tenant; keep `CoverageLedger.entry_id` signature backward compatible or update all callers/tests). Add a two-tenant regression test for report and coverage.

### R1A-4 — MEDIUM — `AEGIS-XSS-001` fires on the function definition line (false positive is verified as VALIDATED/REPRODUCED)

Evidence:
- Lab e2e findings include `AEGIS-XSS-001 app.py line 47` with sink `def render_template_string(template: str, **values: str) -> str:`. The planted vulnerable use is line 55 (`return render_template_string(TEMPLATE, q=q)`). `aegis/tools.py` matches the helper name in a `def` header (impl D flagged this too).
- Because the rule is deterministic, the Verifier re-runs `code.scan` and "confirms" the false positive as `REPRODUCED`.

Impact: v0.1's headline precision claim ("confirmed findings are independently re-derived") is not affected in mechanism, but one of the 13 confirmed lab findings is simply wrong. A security tool that labels its own helper definition as reflected XSS undermines the evidence-before-severity promise.

Required fix: exclude `def ` / `class ` / import / comment lines and calls whose arguments are all string literals from `AEGIS-XSS-001`; keep the real sink at line 55. Add a true-positive/negative fixture. (The deliberate `UNUSED_DEBUG_FLAG = "debug = true"` duplicate marker is a fixture design choice and is not counted here.)

### R1A-5 — LOW — `FIXED` retest evidence does not require action independence from discovery

Evidence: `aegis/findings.py` `_check_fixed()` requires retest evidence refs to be hash-valid, owned, and not already in `finding.evidence_refs`, but does not check that each retest artifact's `source.action_id` differs from discovery action ids (unlike `_check_validation()`). Since evidence ids are unique per `put`, the ref check is mostly sufficient, but a retest could cite an earlier discovery action's artifact that the finding did not reference.

Required fix: apply the same `VALIDATION_ACTION_NOT_INDEPENDENT` rule to `_check_fixed` (artifact `source.action_id` non-empty and disjoint from discovery actions), and add a test.

### R1A-6 — LOW — Report says coverage is fully accounted for when the manifest is empty; SARIF/JSON schemas are shipped but never validated

Evidence: `aegis/report.py` `build_report_md()` prints "Coverage is fully accounted for the expected assets and directions." in the `elif manifest:` branch, which is true for `manifest={}` (no expected coverage known). `schemas/*.json` are referenced by no test; SARIF is checked structurally only (acceptable with stdlib only, but note the limitation in docs). Required: only print the accounted message when `expected_coverage` is non-empty; optional: add a minimal structural validator test against the shipped schemas' required fields, or state in README that full JSON-Schema validation is not run in CI.

### R1A-7 — LOW — Misleading test name

Evidence: `tests/test_e2e.py::E2EValidationTests::test_fail_on_high_exits_2_critical_exits_0` only asserts `fail_on="high"` → 2. The `critical` → 0 case is tested in `tests/test_runner.py::test_fail_on_threshold_controls_findings_exit`. Rename or add the missing assertion so the name matches what it checks.

### Observations (not findings)

- `tests/test_e2e.py::test_raw_lab_secret_never_leaks_into_outputs` scans every file under the out dir (raw evidence included); the raw evidence happens to be redacted-before-store, so the test is stronger than required. Fine.
- Pause/cancel control takes effect only between objectives; documented in the `RunControl` docstring. Acceptable for v0.1.
- FIXED transition still records `finding.retest_environment_digest = discovery_digest`; harmless because equality is enforced, but storing the actual compared retest digest would read better.

## 3. Round-0 assurance findings verified fixed

- A1 VALIDATED preconditions: enforced in `FindingService._check_validation()` — independent actor, proof >= REPRODUCED, new evidence refs, distinct action ids, run id required and stored; e2e asserts discovery/verification action-id disjointness. Verified.
- A2 FIXED preconditions: `_check_fixed()` checks run record exists, COMPLETED, same engagement/tenant, different run, environment digest equal to discovery, fresh evidence refs, proof >= REPRODUCED. Verified in tests/test_findings.py (R1A-5 is the remaining low gap).
- A3 proof ladder and severity: creation forced to OBSERVED, downgrade rejected, severity override human-only with reason. Verified.
- A4 evidence ownership: creation/transition check engagement + tenant; cross-tenant tests present. Verified.
- A5 evidence verify vs meta copy and bundle checks: implemented, tested. Verified.
- A6 verifier exact-condition matching: `VerifierAgent` matches rule_id + sink_fingerprint + occurrence on the same file, and recomputes the exact HTTP condition via `http_conditions`. Verified (R1A-4 is a rule bug, not a verifier-matching bug).
- A7 proof rubric honesty: `HONESTY_BLOCK` in every report, limitations in manifest. Verified.
- A8 dedup identity/lifecycle: trusted formula without title/line, caller dedup_key rejected, rediscovery merges evidence and reopens CANNOT_CONFIRM/FIXED; cross-run counting of prior VALIDATED findings is R1A-2.
- B1–B7, B9–B11 policy/scope/audit/persistence: present in `policy.py`, `broker.py`, `scope.py`, `store.py`, `runner.py`; single-run order verified by tests and code reading.
- C1 exit-code precedence: verified in `runner.py` and tests (1 > 3 > 4 > 7 > 6 > 2 > 0); incomplete reasons include blocked/unaccounted coverage and pending approvals.
- C2 coverage ledger evidence/note rules and runner-computed expected coverage (`{asset: [source_review]} ∪ {host: [passive_http]}`). Verified (tenant gap is R1A-3).
- C3 supervisor maxima, whole-run fingerprint counts, unseen-digest progress, persisted state. Verified in `supervisor.py` and tests.
- C4 objective transition legality. Verified in `runner.py` `OBJECTIVE_TRANSITIONS`.
- D1 resume: same-run pause/resume keeps findings identity and no duplicates; cancelled run cannot resume; RoE revision change denied. Verified (multi-run scoping gap is R1A-2).
- D2 report boundaries: SARIF confirmed-only, JSON all + split counts, Markdown escaping with long fences, HTTP URL locations. Verified.
- D3 `approve` CLI exists and signs approvals; events use catalogued types. Verified.

## 4. What must change before acceptance

R1A-1, R1A-2, R1A-3, R1A-4. R1A-5 and R1A-6 are small and should be fixed in the same round. Re-review required.
