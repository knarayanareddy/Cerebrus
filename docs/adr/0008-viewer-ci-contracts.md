# ADR-0008: Viewer, reports, and CI contracts

Date: 2026-12-28. Status: accepted for v0.1.

## Context

Strix shows the value of a local viewer and portable outputs. The brief requires CI to distinguish confirmed findings from policy, infrastructure, cancelled, or incomplete runs. Untrusted target and repository content flows into reports and the viewer.

## Decision

- Reports: `findings.sarif` (SARIF 2.1.0) contains only confirmed statuses (`VALIDATED`, `FIX_READY`, `RETEST_REQUIRED`, `FIXED`). `findings.json` lists all findings with confirmed and unconfirmed counts. `report.md` counts confirmed findings in the executive summary and lists unverified hypotheses separately. Untrusted strings are escaped; snippets use fences longer than any backtick run; no raw evidence content is embedded.
- Exit codes: `0` clean, `1` infrastructure error, `2` confirmed finding at or above `--fail-on`, `3` policy/scope denial, `4` cancelled, `5` invalid input, `6` incomplete (blocked objective, unaccounted coverage, pending approval, supervisor termination), `7` paused. Precedence: `1 > 3 > 4 > 7 > 6 > 2 > 0`. CI must fail on any non-zero code.
- Viewer (`aegis view`): binds `127.0.0.1` only, requires a random token in the query string, checks the `Host` header, uses constant-time token comparison, escapes all dynamic values, sends `Content-Security-Policy: default-src 'none'` and `X-Content-Type-Options: nosniff`, serves only redacted summaries, never raw evidence or arbitrary files.
- Output files are written atomically (temp file + rename) with owner-only permissions.

## Consequences

- Headless CI works without a UI. Baseline suppression, notifications, and a REST/SSE API remain deferred.
- An incomplete or denied run can never look green in CI.
- The viewer is a local convenience, not a multi-user authenticated console.
