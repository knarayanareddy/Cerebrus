# V3 Wave 1 — Round 3 Fix Record

Date: 2026-12-31. Scope: fixes for round-3 Security and Assurance findings.

## Findings addressed

| Finding | Fix | Evidence |
|---|---|---|
| Security Medium — denied path hides audit gaps / swallows total audit failure | `_denied` now captures the gap id from `_event`, records `AuditWriteError` as `audit status unavailable`, reads `audit_status` for the tenant/engagement scope, populates all four audit manifest fields and incomplete reasons, and uses `EXIT_INCOMPLETE` for manifest, run record and `RunResult` when degraded. `persist=False` resume refusals do not overwrite the earlier manifest but return `EXIT_INCOMPLETE` on audit degradation. | `aegis/runner.py`; `tests/test_audit_frontier.py` |
| Assurance High — report-objective event gap after outputs published leaves clean outputs/exit 0 | `_move_objective` returns the event gap id. After report-objective transitions, `_write_outputs` checks for gap ids or `AuditWriteError`. If any occur, it rewrites all outputs with `EXIT_INCOMPLETE`, degraded audit fields and an audit reason; a double failure rewrites as `FAILED`/incomplete. `_finalize` syncs the final status/event/run record. | `aegis/runner.py`; `tests/test_audit_frontier.py` |
| Assurance Medium — denied manifest ignores audit failure | Addressed by the same denied-path fix above. | `aegis/runner.py`; `tests/test_audit_frontier.py` |

New regression tests cover denied event failure with marker, pre-existing gap
in scope, denied double failure, report-objective event gap, and report-objective
double failure.

Product round-3 verdict: `NO FURTHER REQUIRED CHANGES` (two Low notes only).

## Verification

- Full local suite in this workspace: `python3 -m unittest discover -s tests -t .`
  → **Ran 1120 tests, OK (skipped=13)**, exit 0. The cloud VM has no PostgreSQL
  server, native-crypto/console environment skips, so those cases skip here and
  run in GitHub Actions CI.
- `git diff --check` clean.
- Round-3 review files persisted:
  `docs/reviews/v3-wave-1-round-3-{security,assurance,product}.md`.
- CI/Security on the new head will run after push; implementation head
  `fb31356` earlier passed CI run 53009034862 and Security run 53009034779.
