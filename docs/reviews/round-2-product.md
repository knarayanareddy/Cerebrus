# Round 2 — Product & Open-Source re-review

Reviewer: Product & Open-Source Reviewer (original expert panel). Date: 2026-12-28.
Scope: `README.md`, `docs/LICENSE_DECISION.md`, `.gitignore`, `docs/reviews/fix-round-1.md`, `schemas/`, `examples/`, lab fixture, docs links, and the documented quickstart/CI flow.

## 1. Rating

**9 / 10 (up from 8).**

## 2. Verdict

**NO FURTHER REQUIRED CHANGES.**

## 3. Verification of round-1 findings

| ID | Status | Evidence |
|---|---|---|
| R1P-1 CLI pause/cancel claim | Fixed | README status table and Deferred list now say pause/cancel exist only through the Python `RunControl` API (`aegis.runner.run_scan(..., control=...)`); resume works from the CLI with the same `--run-id`; exit codes 4 and 7 are labelled API-driven. `grep` of `aegis/cli.py` still shows no pause/cancel command, so the docs match the code. |
| R1P-2 CI snippet | Fixed | Snippet starts the lab, then runs a Python readiness loop against `http://127.0.0.1:8080/` (up to ~10 s) before the scan. `evidence verify` runs only when the exit code is 0 or 2 and its failure is not masked (no `|| true`; job uses `set -e`). The SARIF upload step is guarded with `if: always() && hashFiles('out/ci/findings.sarif') != ''`. Snippet shell logic re-checked by reading; readiness loop pattern was exercised against the lab in the quickstart run. |
| R1P-3 stdout wording | Fixed | README: "All commands except `view` print one JSON document to stdout. `view` prints its tokenized URL to stderr and serves until Ctrl+C." |
| R1P-4 "Ruby" in licence doc | Fixed | `docs/LICENSE_DECISION.md` now reads "the Python standard library has no Ed25519 API". `grep` for `Ruby` in README, docs, ADRs, AGENTS.md, lab README: no hits outside review history. |

## 4. Fresh checks run

- Clean temp copy of `aegis/`, `labs/`, `examples/`, `schemas/`, `README.md`, `LICENSE` under `/tmp`; lab app on a free loopback port; quickstart commands run as written:
  - `scope init` -> 0, key mode `600`; `scope approve` -> 0.
  - `run` default `--fail-on high` -> exit `2`, `COMPLETED`, 12 findings all `VALIDATED` (XSS definition-line false positive is gone; new count is 12).
  - `evidence verify --bundle out/lab/evidence-bundle --key aegis.key` -> `{"valid": true, "errors": [], "checked": 23, "signature_valid": true}`, exit 0.
  - `run --fail-on critical` -> exit `0`.
  - Run directory modes: `out/lab` `700`, `report.md` `600`. Manifest carries `expected_coverage`, `coverage`, `coverage_unaccounted` and run-scoped counts (`confirmed: 12`).
- `schemas/*.json` and `examples/roe.lab.json` all parse as JSON; `aegis/tools.py` defines exactly the 9 documented rules.
- Relative Markdown links in README, `docs/*.md`, `docs/adr/*.md`: none broken.
- Forbidden marketing words: only negations ("not an autonomous hacking agent", "not a drop-in replacement", AGENTS.md rule text); no positive use in README or user-facing docs.
- README carried-over/run-scoping text matches the new `findings.json.carried_over` and manifest fields from fix round 1.

## 5. Optional notes (not required)

- `view` has no JSON output as designed; README already says so.
- `README.md` could link `docs/review-process.md` and `docs/reviews/` in the "More detail" line, but the review reports are not product documentation.
- `examples/roe.lab.json` is a DRAFT with a fixed 2026-12-28 window; the quickstart uses `scope init`, so this is only a note if the example is advertised elsewhere.
