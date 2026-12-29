# v1.0 round 4 — Correctness & Assurance Review (final confirmation)

Date: 2026-12-29
Reviewer: Correctness & Assurance Reviewer (independent round 4)
Scope: confirmation of round-3 required fix A3-H-1 and the optional Low doc fixes in
`docs/reviews/v1-round-3-fixes.md`. I did not edit source files; only this report file was
written.

## Rating and verdict

**Rating: 9/10. Verdict: NO FURTHER REQUIRED CHANGES.**

The round-3 regression is fixed, the pinned lab hash matches again, the previously failing
proof tests pass, and the Low documentation fixes are accurate. No new proven defects were
found.

## Verification of round-3 items

| Item | Status | Evidence |
|---|---|---|
| A3-H-1 (High, regression): pinned lab app hash broken by docstring edit | Fixed | `sha256(labs/vulnerable_app/app.py)` = `dc467da1e2b4a52915c804e8cddd267b2c6ebe9e594e569b3bc16b28c156e40b` = `LAB_APP_SHA256` in `aegis/tools_active.py:51`. `python3 -m unittest tests.test_proof tests.test_tools_active` — **27 tests OK**. `app.py` line 1 is back to its original `for AEGIS v0.1 tests.` text; the pin was not changed. `v1-round-3-fixes.md` records the full suite result `702 tests OK (skipped=8)`, consistent with the unchanged test count and the orchestrator's recorded run. |
| Low: skills README public-key filename | Fixed | `skills/README.md:43` now says `/tmp/aegis-skill (signed copy), /tmp/aegis-skill.publisher.pub and /tmp/aegis-skill.trusted_keys.json`; `scripts/sign_example_skill.py:10-11` docstring says `<out>.publisher.pub` / `<out>.trusted_keys.json` next to `--out`. Matches the script's `out.parent / f"{out.name}.publisher.pub"` and `".trusted_keys.json"` writes. The executable `--trust-file` example was already correct. |
| Low: `prove execute` exit-code wording | Fixed | `aegis/cli.py` `prove execute` epilog: "0 only when proved; 5 invalid input; 3 invalid/denied RoE; 6 pending approval, denied proof action or not proved." README:205 matches ("6 when pending/denied/not proved, 3 for an invalid/denied RoE"). `_cmd_prove` returns 3 only for an invalid/unapproved RoE and falls through to `EXIT_INCOMPLETE` (6) for a failed/denied proof action. Verified with `python3 -m aegis prove execute --help`. |
| Low: duplicate nginx row in notices | Fixed | `THIRD_PARTY_NOTICES.md` has a single remaining row listing `node:22-alpine` (build) and `nginxinc/nginx-unprivileged` (optional runtime) for the console Dockerfile. |
| Low: THREAT_MODEL row 21 console wording | Fixed | Row 21 now says "Console only partially browser-checked in this VM (see README); verify in your deployment", matching the README status row and `console/README.md`. |

## Regression check on round-3 edits

- `labs/vulnerable_app/app.py`: restored hash matches the pin; proof/tools_active tests pass
  (27 OK).
- `aegis/cli.py`: only help epilog strings changed; focused `prove execute --help` shows the
  corrected wording; earlier round-2 checks already confirmed `tests.test_cli_v2` passes.
- Docs (`skills/README.md`, `scripts/sign_example_skill.py` docstring, `README.md`,
  `THIRD_PARTY_NOTICES.md`, `docs/THREAT_MODEL.md`): checked the edited lines; output names
  and exit-code descriptions match the code.
- Stale `_v1.py` test names remain only in the historical round-2 review/fix-record text
  that describes the old mismatch; the current fix records (`v1-round-1-fixes.md`,
  `v1-round-2-fixes.md`, `v1-round-3-fixes.md`) cite existing files.

## Optional notes (not required)

- Worker `out_dir` confinement and defense-in-depth tenant assertions in worker handlers,
  the EvidenceStore shared-blob mode collision (fail-closed), and the lack of a job fencing
  token remain documented residual items.
- Console browser verification remains partial as documented (login, New run through
  worker `DONE`/run `COMPLETED`, findings list/detail, agent tree after reload,
  Approvals/Admin render; engagement-picker refresh fix built/unit-tested but not
  re-clicked; approval/remediation/retest submission clicks and other screen sizes not
  exercised).
- `labs/vulnerable_app/app.py` keeps its original v0.1 docstring because it is hash-pinned;
  the lab README carries the v1.0 label.
- Unverified live services (LLM providers, GitHub, Neo4j, Docker, Kubernetes, browser
  driver) and pure-Python crypto/sandbox caveats remain truthfully labeled in README and
  THREAT_MODEL.

## Checks run

- `sha256(labs/vulnerable_app/app.py)` vs `LAB_APP_SHA256` — match.
- `python3 -m unittest tests.test_proof tests.test_tools_active` — **27 tests OK**.
- `python3 -m aegis prove execute --help` — exit-code wording verified.
- Grep/sha256 checks of README, skills/README.md, scripts/sign_example_skill.py,
  THIRD_PARTY_NOTICES.md, docs/THREAT_MODEL.md, and review fix records.
- Not rerun here: full 702-test suite (recorded in `v1-round-3-fixes.md`), PostgreSQL
  suites, Go tests, integration/full-stack smokes, console build, browser session.

## Verdict

No required changes remain.

**NO FURTHER REQUIRED CHANGES**
