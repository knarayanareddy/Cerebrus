# Fix round 1 — implemented fixes

Date: 2026-12-28. Brief: `docs/reviews/fix-round-1-brief.md`. Full suite after fixes: `python3 -m unittest discover -s tests -t .` -> 353 tests, OK.

| Finding | Severity | Fix | Files |
|---|---|---|---|
| R1S-1 resume trusts stored environment | high | Resume compares fresh `environment` with stored run record; differs -> exit 3 `ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED`, zero new actions | `aegis/runner.py`, `tests/test_runner.py` |
| R1S-2 denied run id guard dead | low | `resuming` decided by record presence; DENIED run record carries `roe_hash`/`roe_revision`; reuse -> exit 3 `RUN_WAS_DENIED_USE_NEW_RUN_ID` | `aegis/runner.py`, `tests/test_runner.py` |
| R1S-3 approval cross-engagement | low | `create_approval` raises `ENGAGEMENT_MISMATCH` / `TENANT_MISMATCH` | `aegis/broker.py`, `tests/test_broker.py` |
| R1S-4 non-RoE input traceback | low | `run_scan` checks `isinstance(roe, RoE)` -> exit 5 `INVALID_ROE_OBJECT` | `aegis/runner.py`, `tests/test_runner.py` |
| R1A-1 second run `EVIDENCE_INVALID` | high | Bundle exports only this run's artifacts; outputs staged and published after bundle export; export failure -> FAILED manifest, exit 1 | `aegis/runner.py`, `aegis/report.py`, `tests/test_runner.py` |
| R1A-2 prior-run findings counted | high | `finding_belongs_to_run`; exit/SARIF/confirmed counts are run-scoped; `carried_over` listed separately; Verifier re-validates rediscovered findings in a new run; `RETEST_REQUIRED -> VALIDATED` sets `validated_run_id` and fresh evidence | `aegis/report.py`, `aegis/runner.py`, `aegis/agents.py`, `aegis/findings.py`, `tests/test_agents.py`, `tests/test_runner.py`, `tests/test_report.py`, `tests/test_findings.py` |
| R1A-3 tenant scoping | medium | Coverage entry id includes tenant; `entries/summary/unaccounted` filter by tenant; report builders take `tenant_id`; runner passes tenant | `aegis/coverage.py`, `aegis/report.py`, `aegis/runner.py`, `tests/test_coverage.py`, `tests/test_report.py`, `tests/test_runner.py` |
| R1A-4 `AEGIS-XSS-001` def-line false positive | medium | Rule ignores `def`/`class`/import/comment lines and all-string-literal calls; lab helper no longer hits; real sink still hits | `aegis/tools.py`, `tests/test_tools.py` |
| R1A-5 FIXED action independence | low | Retest evidence must have a non-empty action id disjoint from discovery actions; actual compared digest stored | `aegis/findings.py`, `tests/test_findings.py` |
| R1A-6 empty-manifest coverage message | low | "fully accounted" only when `expected_coverage` is non-empty; SARIF `verified` derives from status; README notes schema validation is structural | `aegis/report.py`, `README.md`, `tests/test_report.py` |
| R1A-7 misleading test name | low | Renamed test asserts both high -> 2 and critical -> 0 | `tests/test_e2e.py` |
| R1P-1 CLI pause/cancel claim | medium | README: pause/cancel via Python `RunControl` API only; resume via CLI `--run-id`; CLI pause/cancel added to Deferred; exit 4/7 marked API-driven | `README.md` |
| R1P-2 CI snippet | medium | Readiness loop after lab start; guarded, un-masked `evidence verify`; `hashFiles` guard on SARIF upload | `README.md` |
| R1P-3 "all commands print JSON" | low | Wording corrected for `view` | `README.md` |
| R1P-4 "Ruby" in license doc | low | Removed; reads "the Python standard library has no Ed25519 API" | `docs/LICENSE_DECISION.md` |

Not changed (optional notes accepted for v0.2): single-process approval consumption, mutable RoE reference inside the broker, `.gitignore` example improvements beyond the listed ones were applied.
