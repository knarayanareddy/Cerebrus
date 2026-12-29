# Round 2 — Security Architecture re-review (AEGIS v0.1)

Reviewer: Security Architecture Reviewer (original expert panel), round 2 re-review
Date: 2026-12-28
Scope: fixes listed in `docs/reviews/fix-round-1.md` against `docs/reviews/round-1-security.md`, plus regression checks on `aegis/runner.py`, `aegis/report.py`, `aegis/broker.py`, `aegis/agents.py`, `aegis/findings.py`, `aegis/tools.py`, `aegis/coverage.py`, `docs/reviews/fix-round-1-brief.md`, `docs/ARCHITECTURE_MVP_ADDENDUM.md`. No product code changed.

## 1. Rating and verdict

**Security readiness of v0.1: 9 / 10.**

**NO FURTHER REQUIRED CHANGES**

All four round-1 security findings are verified fixed in code and by independent probes. The round-1 assurance fixes (run-scoped findings and bundles, rediscovered revalidation in a new run, tenant scoping, XSS rule change) were reviewed for security regressions and none was found. Remaining items are optional low-severity hardening notes for v0.2.

## 2. Round-1 findings verified fixed

| ID | Severity | Status | Verification |
|---|---|---|---|
| R1S-1 resume trusts stored environment | high | **fixed** | `runner.py:754-785` computes the fresh `environment` (asset, canonical URL, source digest, tool versions), compares it with the stored run record, and returns `_denied("ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED", persist=False)` on any difference (exit 3, zero new actions, record and manifest untouched). Probe: paused run (exit 7), edit `app.py`, resume with same `run_id` -> exit 3 `ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED`, action count unchanged, PAUSED record identical. Unchanged resume -> exit 0 COMPLETED, same `environment_digest`. Different `--url` -> exit 3. |
| R1S-2 denied run id reuse | low | **fixed** | `runner.py:754-758`: `resuming` is decided by record presence; `status == DENIED` is refused with `RUN_WAS_DENIED_USE_NEW_RUN_ID` regardless of `roe_hash`; denied records now include `roe_revision` and `roe_hash` (`runner.py:633-665`). Probe: denied run (out-of-scope repo) -> exit 3; valid RoE reused with same `run_id` -> exit 3 `RUN_WAS_DENIED_USE_NEW_RUN_ID`, zero actions in store. |
| R1S-3 `create_approval` signs foreign actions | low | **fixed** | `broker.py:134-138` raises `ValueError("ENGAGEMENT_MISMATCH")` / `ValueError("TENANT_MISMATCH")` unless the action matches the verified RoE. Probe: cross-engagement -> `ENGAGEMENT_MISMATCH`, cross-tenant -> `TENANT_MISMATCH` (no approval row created), valid -> signed `hmac-sha256:` approval. |
| R1S-4 non-`RoE` input traceback | low | **fixed** | `runner.py:590-595`: `isinstance(roe, RoE)` check returns `status="invalid"`, exit 5, `INVALID_ROE_OBJECT` before any path/store access. Probe: dict input -> exit 5, no traceback. |

## 3. Regression review of round-1 assurance fixes

- **Run-scoped findings and bundles (R1A-1, R1A-2).** `runner._run_evidence_artifacts` exports only artifacts from actions whose objective belongs to this run plus this run's finding refs, verified against the current evidence store; outputs are staged in `.staging-*` and published after the signed bundle export, with a `FAILED` manifest on error. `split_run_findings` / `finding_belongs_to_run` scope the exit code, SARIF and executive summary to this run's findings. Probe with one shared store and two out dirs: run 1 on the lab -> exit 2, all findings `VALIDATED`; run 2 on clean source plus the same lab URL -> exit 0, run-2 findings are only web conditions with `validated_run_id == run_cli_probe2`, run-1 source findings appear only under `carried_over` (`validated_run_id != run 2`), no ID overlap, no duplicates; both bundles verify with the key.
- **Rediscovered revalidation and `RETEST_REQUIRED -> VALIDATED`.** `agents.VerifierAgent` candidates are `DRAFT` or findings with a `rediscovered` history entry for the current `run_id`; `findings.transition` now requires fresh independent `verification_evidence_refs` and a non-discovery `verification_action_id` on that edge, then sets `validated_run_id`/`validated_by`. Cross-run revalidation keeps the evidence-before-severity invariant; no path validates an untouched finding.
- **Tenant scoping (R1A-3).** Coverage entry ids include tenant and report builders/runner pass the run tenant; findings/evidence lookups still check engagement and tenant. No cross-tenant path introduced.
- **`AEGIS-XSS-001` rule change (R1A-4).** `_rule_xss` suppresses only `def`/`class`/import/comment lines, calls whose arguments are all string literals, and literal assignments; calls with non-literal arguments still fire. Probe: lab scan now reports exactly one `AEGIS-XSS-001` at line 55 (the real sink), not the helper definition.
- **XSS / secret handling unchanged.** Lab secret `sk-lab-not-a-real-key-0123456789` absent from every file under the probe out dir (including raw evidence); out dir mode `700`; signed bundle verifies (`valid: true`, `signature_valid: true`).

## 4. Commands run

- Focused security suites: `python3 -m unittest tests.test_scope tests.test_egress tests.test_policy tests.test_roe tests.test_broker tests.test_evidence tests.test_findings tests.test_tools tests.test_agents` -> 235 tests, OK.
- Full suite: `python3 -m unittest discover -s tests -t .` -> 353 tests, OK (84 s).
- Independent probe script (33 assertions, loopback lab only, temp dirs under `/tmp`, deleted after the run): 33/33 pass. Covered R1S-1..4, CLI `scope init/approve/validate`, `run`, `evidence verify --key`, secret scan, permissions, and the two-run shared-store case.

## 5. Optional notes for v0.2 (not required)

- `_run_evidence_artifacts` silently skips a run-finding evidence ref whose `EvidenceStore.verify` returns False (for example, the blob was deleted after validation). Fail the output write (`FAILED` manifest, exit 1) instead so the bundle can never silently omit an artifact cited by `findings.json`.
- `_source_digest` caps at 500 files / 20 MB; an edit outside those caps during a pause would not change the resume digest. State the cap in the manifest limitations or hash larger trees.
- Approval consumption remains atomic within one process; use a conditional `UPDATE ... WHERE consumed_at IS NULL` when parallel workers arrive (unchanged from round 1).
- On resume refusal a `run.failed` audit event is appended; no action, evidence, or run record is written. This is acceptable and preferable to logging nothing.
