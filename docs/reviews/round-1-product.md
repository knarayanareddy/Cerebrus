# Round 1 — Product & Open-Source CODE + DOCS review

Reviewer: Product & Open-Source panel (original expert panel). Date: 2026-12-28.
Scope: `README.md`, `LICENSE`, `.gitignore`, `AGENTS.md`, `examples/`, `labs/`, `schemas/`, `docs/*.md`, `docs/adr/*.md`, `aegis/cli.py`, `aegis/runner.py`, `aegis/report.py`, `aegis/viewer.py`. I also ran the quickstart in a clean copy of the repo (`aegis/`, `labs/`, `examples/`, `schemas/` copied to a temp dir, lab on loopback port 18765, outputs under the temp dir). No product files were changed.

## 1. Rating and verdict

**Rating: 8 / 10. Verdict: FIX REQUIRED (2 medium, 2 low findings; no blockers, no high).**

The documentation is honest about scope, the quickstart works as written, the exit-code contract matches real behavior, and the round-0 product findings are fixed. Two claims in the README still outrun the CLI, and the CI snippet is not reliable as written. Fix the medium items and this reviewer has no further required changes.

## 2. Findings

### R1P-1 — Medium — README claims operator pause/cancel, but the CLI cannot pause or cancel a run

Evidence:
- `README.md` line 28: "Operator controls | Pause, resume (same `run_id`), cancel; persisted budget and supervisor state". Line 93: exit `4` "Cancelled by operator"; line 95: exit `7` "Paused by operator (resume with the same `--run-id`)".
- `aegis/cli.py` has no pause or cancel command, no control file, and no `SIGINT`/`signal` handler. `grep -n "RunControl\|SIGINT\|signal" aegis/cli.py` returns nothing.
- `RunControl` exists only in `aegis/runner.py` (`run_scan(..., control: RunControl | None = None)`, docstring "In-process pause / resume / cancel control checked between objectives"). It is reachable only from Python code, not from `python3 -m aegis run`.

An operator who reads the README will look for a pause key or command and will not find one. Exit `4` and `7` are real, but only for runs driven through the Python API (tests do this).

Required fix (choose one):
- (a) Reject this wording: change line 28 to "Pause, resume (same `run_id`), cancel via the Python `RunControl` API (`aegis.runner.run_scan(..., control=...)`); no CLI pause/cancel command in v0.1", add "CLI pause/cancel commands" to the Deferred list, and footnote exit codes `4`/`7` as API-driven. Keep resume via `run --run-id` (that part works from the CLI).
- or (b) Add a real CLI control path (for example `SIGINT` → pause checkpoint, second `SIGINT` → cancel, or a control file flag) and a test for it.

### R1P-2 — Medium — README CI snippet is flaky and hides evidence-verify failures

Evidence (`README.md` "Use in CI" snippet):
1. `Start lab app` step runs `python3 labs/vulnerable_app/app.py --port 8080 &` and the next step immediately calls `scope ...` and `run ... --url http://127.0.0.1:8080/`. There is no readiness check (`sleep`, retry probe, health wait). If the server has not bound the port yet, `http.observe` fails and the job fails for the wrong reason.
2. `python3 -m aegis evidence verify --bundle out/ci/evidence-bundle --key aegis.key || true` discards the verification result. A tampered or broken bundle would still pass that step. This contradicts the README's own "Exit `0` is the only clean result" rule.
3. `Upload SARIF` uses `if: always()` with `sarif_file: out/ci/findings.sarif`. When the run exits `3` (policy), `4`, `5`, or `1` before reports are written, that file does not exist and `upload-sarif` fails the job with an unrelated error.

Required fix in the README snippet:
- After starting the lab, wait until it answers, for example:
  `python3 - <<'PY'` loop that opens `http://127.0.0.1:8080/` for up to ~10 s with `urllib.request` and exits 1 on timeout `PY`.
- Run `evidence verify` only when the bundle exists and make failure fail the job: `if [ "$code" = "0" ] || [ "$code" = "2" ]; then python3 -m aegis evidence verify --bundle out/ci/evidence-bundle --key aegis.key; fi` (no `|| true`).
- Guard the SARIF upload: `if: always() && hashFiles('out/ci/findings.sarif') != ''`.

### R1P-3 — Low — "All commands print JSON to stdout" is false for `view` and imprecise for `run`

Evidence: `README.md` line 81. `aegis/cli.py` line 409 writes the viewer URL to `stderr` with `sys.stderr.write(f"AEGIS viewer running at {handle.url}\nPress Ctrl+C to stop.\n")`; `view` prints no JSON and blocks until interrupted. `scope validate`, `run`, `evidence verify`, `approve`, `scope init/approve/revoke` do print one JSON document to stdout (verified in the quickstart run).

Required fix: replace line 81 with: "All commands except `view` print one JSON document to stdout. `view` prints its tokenized URL to stderr and serves until Ctrl+C. Errors go to stderr without tracebacks. Every help screen shows the authorized-use notice."

### R1P-4 — Low — `docs/LICENSE_DECISION.md` mentions Ruby for no reason

Evidence: "the Ruby/Go/Python standard library has no Ed25519 API". This is a Python repository; "Ruby" is an accidental leftover.

Required fix: change to "the Python standard library has no Ed25519 API".

### Optional notes (not required)

- `.gitignore` covers `out/`, `*.db`, `*.sqlite*`, `keyfile`, `*.key`, `.cloud-attachments/`, `__pycache__/`, `roadmap-app/node_modules/`, `run-*/`. The quickstart also writes `draft.json` and `roe.json` in the repo root (not sensitive). Adding `draft.json`, `roe.json`, and `roadmap-app/dist/` would keep `git status` clean after a quickstart.
- `examples/roe.lab.json` is a DRAFT with a fixed 2026-12-28 → 2026-12-29 window; it must be passed through `scope approve` with a key and regenerated for the current date. The quickstart correctly uses `scope init`, so this is only a note if the example is advertised elsewhere.
- `LICENSE` is the standard Apache-2.0 text with the appendix filled in ("Copyright 2026 Cerebrus contributors"). Good.

## 3. Round-0 product findings — verified fixed

| # | Round-0 finding | Verified |
|---|---|---|
| 1 | Identity conflict | Fixed. README title and intro: "Cerebrus — AEGIS v0.1 core. **Authorized, evidence-first red-team tool.**" Authorization notice present. `python3 -m aegis --help` header: "AEGIS v0.1 core: authorized, evidence-first red-team tool." No "autonomous hacking" outside a negated statement in the charter. |
| 2 | "Find and fix" half-claimed | Fixed. README: "**There is no automated fix in v0.1; remediation is manual.**" `run-manifest.json.limitations` from my run: `["no automated fix; remediation is manual", "in-process execution; not an OS sandbox", "rule defaults, no LLM, proof max REPRODUCED", "host scope only, no port scope", "raw evidence may contain secrets; reports use redacted copies", "HMAC-SHA256 shared operator key; asymmetric signing is deferred"]`. |
| 3 | "Combines" overclaim | Fixed. README: "implements patterns from four open-source red-team projects … It does not replace any of them." `docs/UPSTREAM_MAPPING.md` has one row per brief capability (11 rows, matching the capability matrix) with adopted/partial/deferred and file paths. |
| 4 | Licence/provenance files | Fixed. Root `LICENSE` (Apache-2.0, 11351 bytes), `docs/LICENSE_DECISION.md` (no code copied; AGPL clean-room; PentAGI EULA reviewed and not relied on), `docs/pinned-sources.lock` (all four honest `UNPINNED — must resolve before any code import`), `docs/PROVENANCE.md` (module ledger, clean-room). All agree. |
| 5 | First-run UX | Fixed. `scope init` exists, creates the key mode `0600` (verified `600 aegis.key`), writes a valid 24 h DRAFT RoE; quickstart ran copy-paste in a clean temp copy. |
| 6 | Approve CLI undefined | Fixed. `approve --store --roe --key --action-id --approved-by [--strength] [--ttl]` is defined in the README table and `--help`; `tests/test_cli.py::CliApprovalTests::test_approve_action_creates_signed_approval` passes (9/9 CLI tests OK). |
| 7 | Repo hygiene | Fixed (notes above are optional). Key, `out/`, DBs and attachments are ignored. |
| 8 | CI story | Snippet exists with exit semantics and baseline deferral stated; quality issues tracked in R1P-2. |
| 9 | Honesty of report | Fixed. `report.md` contains the honesty block ("Deterministic static rules…"); README repeats no-exploit, no-LLM, proof max REPRODUCED, rule-default severity. |
| 10 | Viewer contract | Fixed. `view` printed a loopback URL; without token HTTP 403; with token 200; with `Host: evil.example` 403. CSP/escaping covered by `tests/test_viewer.py`. |
| 11 | Gate status | Fixed. `docs/PRODUCT_CHARTER.md` §6 has the G0–G11 table (G0–G5 partial/not met, G6 partial, G8/G10/G11 not started); non-goals listed. |
| 12 | Lab key confusion | Fixed. Lab README calls `sk-lab-not-a-real-key-0123456789` synthetic; my grep of the run directory found the value only under `evidence-store/raw/` (no leak into reports, JSON, SARIF, manifest, bundle or DB). |
| 13 | Deferred features listed | Fixed. README Deferred list and `UPSTREAM_MAPPING.md` name the deferred brief features explicitly. Only gap: CLI pause/cancel (R1P-1). |

## 4. Checks I ran

- Quickstart in clean temp copy against the lab on loopback `18765`:
  - `scope init` → exit 0; key and draft mode `600`.
  - `scope validate` on DRAFT → exit 3; `scope approve` → exit 0; `scope validate` → `{"valid": true, "status": "APPROVED", "signature_valid": true, "window_valid": true, ...}` exit 0.
  - `run` (default `--fail-on high`) → exit 2, status `COMPLETED`, 13 confirmed findings, all `VALIDATED`.
  - `evidence verify --key` → `{"valid": true, "errors": [], "checked": 23, "signature_valid": true}` exit 0; without `--key` → `signature_valid: null`, exit 0 (matches README note).
  - `run --fail-on critical` → exit 0.
  - Out-of-scope (host excluded in RoE) → exit 3, status `DENIED`, error `RESOLVED_IP_EXCLUDED`, zero `GET` lines in the lab server log.
  - Missing `--source-root` → exit 5, message to stderr, no traceback.
  - Run directory: `700` on `out/lab`, `600` on reports/manifest; `aegis.db`, `findings.json`, `findings.sarif` (SARIF 2.1.0, 13 results), `report.md`, `run-manifest.json` (all expected keys incl. `expected_coverage`, `coverage_unaccounted`, `incomplete_reasons`), `evidence-bundle/`, `evidence-store/` all present.
  - `view`: 403 without token, 200 with token, 403 with wrong `Host`.
- Help screens: `--help` for top level and `scope`, `scope init/approve/revoke/validate`, `approve`, `run`, `evidence`, `evidence verify`, `view` all show the authorized-use notice (epilog count 1 each). `python3 -m aegis --version` → `aegis 0.1.0`.
- Forbidden marketing words: only negations ("not a drop-in replacement", "not tamper-proof") or rule text in the addendum/AGENTS.md; no positive use.
- JSON: `schemas/*.json` and `examples/roe.lab.json` all parse.
- Markdown links in README, `docs/*.md`, `docs/adr/*.md`, `AGENTS.md`, lab README: none missing.
- `tests/test_cli.py`: 9 tests, OK.

## 5. Final statement

**FIX REQUIRED** until R1P-1 and R1P-2 are resolved. If R1P-3 and R1P-4 are fixed in the same change, I expect no further required changes in round 2; only optional notes remain.
