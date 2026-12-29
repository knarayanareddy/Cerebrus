# v1.0 round 3 — Correctness & Assurance Review (final re-review)

Date: 2026-12-29
Reviewer: Correctness & Assurance Reviewer (independent round 3)
Scope: verification of `docs/reviews/v1-round-2-assurance.md` required items and
`docs/reviews/v1-round-2-fixes.md`, plus regression checks on the round-2 edits.
I did not edit source files; only this report file was written.

## Rating and verdict

**Rating: 7/10. Verdict: FIX REQUIRED.** One High-severity regression was introduced by
the round-2 low-severity documentation fix: editing the docstring in
`labs/vulnerable_app/app.py` changed the lab app's SHA-256, so it no longer matches the
pinned `LAB_APP_SHA256`. R3 proof preparation fails closed with
`LAB_APP_HASH_MISMATCH`, and 7 tests now error in `tests.test_proof` and
`tests.test_tools_active`. All other round-2 required items (security H-1, console status
docs, fix-record citations, proof wording, README test command, skills docs, CLI help
epilogs, notices, gitignore, scrape config) are verified fixed.

## Required change

### H-1 (High, proven regression): Pinned lab app hash broken by docstring edit

- **Where:** `labs/vulnerable_app/app.py:1` was changed from `for AEGIS v0.1 tests.` to
  `for AEGIS v1.0 tests.` (round-2 fix P2-L-3). `aegis/tools_active.py:51` still pins
  `LAB_APP_SHA256 = "dc467da1e2b4a52915c804e8cddd267b2c6ebe9e594e569b3bc16b28c156e40b"`.
- **Evidence:**
  - `sha256(labs/vulnerable_app/app.py)` is now
    `fdc8912e91520e10e067fc29c610168a590116120d415d6bc4403057a2b5e4eb` (does not equal
    `LAB_APP_SHA256`).
  - `python3 -m unittest tests.test_proof` → **4 errors**, all
    `aegis.proof.ProofError: LAB_APP_HASH_MISMATCH: lab app source hash does not match
    the pinned hash` (`ProofRunner.prepare` at `aegis/proof.py:134-138`).
  - `python3 -m unittest tests.test_tools_active` → **3 errors**
    (`ProofLabDemoToolTest.test_secret_proof_never_returns_secret_value`,
    `test_sql_proof_demonstrates_injection`, `test_xss_proof_demonstrates_impact_with_canary`).
  - `python3 -m unittest tests.test_runner tests.test_sessions tests.test_specialists
    tests.test_worker tests.test_findings` → 137 tests OK (the failure is isolated to the
    pinned lab proof tests).
- **Impact:** R3 `proof.lab_demo` / `prove prepare` cannot run against the shipped lab
  fixture; the round-1/round-2 fix records claim all proof tests pass, but they fail
  after the round-2 docstring edit. The round-2 verification section explicitly said the
  full Python suite would run in the final pass, which is how this was missed.
- **Required fix:** revert `labs/vulnerable_app/app.py` line 1 to its original text
  (`"""Deliberately vulnerable lab application for AEGIS v0.1 tests.`) so the pinned
  `LAB_APP_SHA256` is valid again (preferred: keeps the trusted pin unchanged; the lab
  README can keep the v1.0 label since only `app.py` is hashed). Alternatively update
  `LAB_APP_SHA256` to the new hash, but do not edit `app.py` without updating the
  constant. Then rerun the full Python suite (`python3 -m unittest discover -s tests
  -t .`) and record the real result in `docs/reviews/v1-round-2-fixes.md` / next fix
  record.

## Round-2 required items verified

| Item | Status | Evidence |
|---|---|---|
| S2-H-1 (High) non-admin tenant token bypass | Fixed | `controlplane/internal/api/auth_handlers.go:304-314` rejects non-admin `tenant:` scopes with `403 FORBIDDEN`; `TestNonAdminCannotMintTenantToken` (`api_test.go:795`) covers viewer/operator rejection, tenant isolation after rejection, and own-tenant role-reducing token. `go test ./...` + `go vet ./...` OK. README:243, `docs/THREAT_MODEL.md:63` and `console/src/views/Admin.tsx:190-194` say tenant scopes are admin-only. |
| A2-M-1 / P2-M-4 console verification status | Fixed | README status row, `console/README.md` "Verified in this environment" and `docs/reviews/v1-round-1-fixes.md` now agree: partial browser session listed, engagement-picker refresh fix built/unit-tested but not re-clicked, unverified interactions stated. |
| A2-L-1 fix-record test citations | Fixed | Every `tests/test_*.py` path cited in `v1-round-1-fixes.md` and `v1-round-2-fixes.md` exists on disk; no stale `_v1.py` names remain. |
| A2-L-2 README proof hash wording | Fixed | README Quickstart 3 says two distinct actions with distinct ids and action hashes (different canaries), each bound to its own strong approval. Matches `aegis/proof.py:95-165` (`_new_action` fresh id/canary per action; per-action `action_hash`). |
| P2-M-1 README test command | Fixed | README now uses `npm --prefix console run typecheck` (and `ci`/`test`/`run build`); `npm --prefix console run typecheck` exits 0; package scripts exist. |
| P2-M-2 skills sign docs | Fixed (flow works) | `skills/README.md` now says `skill sign` requires a key matching `publisher_public_key`, and the template uses `scripts/sign_example_skill.py`. Ran the script in `/tmp`: signed copy + trust file produced. See Low note below on the `.pub` filename. |
| P2-M-3 CLI help exit codes / pause notes | Mostly fixed | Checked `--help` for `remediate`, `retest`, `prove prepare/execute`, `skill sign/verify`, `pause/cancel/resume`: descriptions and exit-code epilogs are present and match `aegis/cli.py` except the `prove execute` "policy denial" wording noted below. |
| P2-M-5 THIRD_PARTY_NOTICES runtime base | Fixed | Notices now list `golang:1.23-bookworm` + `debian:bookworm-slim` for the control plane and `node:22-alpine` / `nginxinc/nginx-unprivileged` for the console, matching the Dockerfiles. |
| P2-L-1/2/4/5 docs, gitignore, scrape config | Fixed | Bullet fixed; `*.trusted_keys.json` in `.gitignore`; console README test comment `tests/*.test.ts`; `deploy/observability/prometheus-scrape.example.yaml` parses with PyYAML and is linked from `deploy/README.md`. |
| P2-L-3 labels | Partially fixed, caused H-1 | Lab README and pinned-sources updated; `app.py` docstring update broke the pinned hash (H-1 above). |

## Low / optional notes

- **Low (documentation): `skills/README.md` public-key filename is wrong.**
  `scripts/sign_example_skill.py` writes `<out>.publisher.pub` and
  `<out>.trusted_keys.json` next to the output directory (verified:
  `/tmp/r3skill.publisher.pub`, `/tmp/r3skill.trusted_keys.json`), not
  `/tmp/aegis-skill.pub` as the new `skills/README.md` comment says. The script's own
  docstring (`scripts/sign_example_skill.py:10-11`) also says `<out>/publisher.pub` and
  `<out>/trusted_keys.json` instead of `<out>.publisher.pub` / `<out>.trusted_keys.json`
  next to `--out`. Fix both strings when touching docs.
- **Low (documentation/help): `prove execute` "policy denial" exit code.** The
  `prove execute` epilog and README say exit `3` for "policy denial", but
  `_cmd_prove` only returns `3` for an invalid/unapproved RoE; a denied proof action
  comes back from `ProofRunner.execute` as `status: failed`/`pending_approval` and the CLI
  returns `6` (`EXIT_INCOMPLETE`) at `aegis/cli.py:923`. Either drop "or policy denial"
  from the `prove execute` help/README or return `3` for a policy-denied proof action
  (6 is non-zero and fail-closed, so this is not a security defect). `prove prepare`,
  `remediate`, `retest`, `skill verify` epilogs match the code I read.
- Round-2 fixes for worker `out_dir` confinement/defense-in-depth tenant assertions,
  EvidenceStore shared-blob mode collision, and job fencing token remain optional as
  recorded in `v1-round-2-fixes.md`; documented honestly in README/THREAT_MODEL.

## Checks run

- `PATH="$PWD/.tools/go/bin:$PATH" go -C controlplane test ./...` and `vet ./...` —
  **OK** (api/auth cached, includes new tenant-token test).
- `python3 -m unittest tests.test_cli_v2 tests.test_skills tests.test_report_baseline
  tests.test_deploy_manifests` — **70 tests OK**.
- `npm --prefix console run typecheck` and `npm --prefix console test` — **OK**
  (8 tests pass); `console/dist` contains the updated admin-only wording.
- `python3 -m unittest tests.test_proof` — **4 errors (H-1)**.
- `python3 -m unittest tests.test_tools_active tests.test_findings` — **3 errors (H-1,
  all in `test_tools_active`)**.
- `python3 -m unittest tests.test_runner tests.test_sessions tests.test_specialists
  tests.test_worker tests.test_findings` — **137 tests OK**.
- PyYAML parse of `deploy/observability/prometheus-scrape.example.yaml` — OK
  (`scrape_configs[0].job_name == aegis-controlplane`).
- `scripts/sign_example_skill.py --out /tmp/r3skill --key /tmp/r3publisher.key` —
  produced `/tmp/r3skill.publisher.pub` and `/tmp/r3skill.trusted_keys.json`.
- Not rerun here: full 702-test Python suite, PostgreSQL suites, integration/full-stack
  smokes, console build, browser session.

## Verdict

Fix H-1 (restore the pinned lab app hash and rerun the full Python suite) and refresh the
round-2/fix-record verification numbers. The two Low documentation notes can be fixed in
the same pass. After that, this reviewer has no further required assurance changes.
