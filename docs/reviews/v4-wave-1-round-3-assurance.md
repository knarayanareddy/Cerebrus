# V4 Wave 1 — Round 3 Correctness & Assurance Review

Date: 2027-01-01. Reviewer: fresh independent Correctness & Assurance critic
(did not implement V4 code or fixes). Scope: local HEAD
`4786246d243f753f7c6269aaa75a51442f902884` (clean tree) over base
`3ae4344a14ea38024f33883cc1947a83ab6d2419`, including `docs/ROADMAP_V4.md`,
`docs/EXPERTS_V4.md`, `docs/ARCHITECTURE_V4_ADDENDUM.md`, the round-1/round-2
critic and fix records, V4-02 verification changes, V4-03 parser/sandbox
changes, V4-04 migration changes, and README/docs truth updates.

Reported facts: fix-round combined run `Ran 250 tests in 238.165s`, `OK
(skipped=8)`; full suite on the consolidated fix tree was not rerun. This
critic ran `python3 -m unittest tests.test_retest tests.test_agents
tests.test_e2e tests.test_parser_isolation tests.test_pgstore
tests.test_benchmark_schema tests.test_release_artifacts` ->
`Ran 110 tests in 116.481s`, `OK (skipped=7)`.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| V4-02 proof/verification semantics | 8/10 | Static `code.scan` re-matches (including same-action taint) stay `TRIAGE`/`CORROBORATED`; dynamic `http.observe` and trusted proof checks remain. |
| Retest correctness | 2/10 | `_fresh_probe` always returns `matched=False` for static probes, so a changed source tree can be marked `FIXED` even when the rule still fires (V4R3-A-1). |
| V4-03 parser isolation | 8/10 | `code.scan` and remediation scans run in bounded sandbox children; no trusted `scan_text`/`ast.parse` remains in `aegis/remediation.py`; remediation timeout/crash test is still missing (V4R3-A-2). |
| V4-03 sandbox acceptance | 5/10 | Startup self-test and K8s network hardening exist, but rootless/container/AppArmor/SELinux and broad Linux CI adversarial proof remain open (V4R3-A-4). |
| V4-04 migration correctness | 8/10 | Strict versioned discovery, explicit 0005 allowlist, fail-closed unknown numeric migration test, and fresh-schema PG test added (PG skipped locally). |
| Test quality and record hygiene | 6/10 | Strong new contract tests, but the retest false-FIXED path is untested and a committed fix record contains malformed tool markup (V4R3-A-3). |
| Honest claims and status | 8/10 | Docs explicitly keep V4-02/V4-03 caps and historical CI snapshot separation; no production/parity claim. |

## 2. Findings

### V4R3-A-1 — High — Static retest marks a still-present finding `FIXED` on any changed source tree

- **Where:** `aegis/retest.py:148-169` (`matched = False`; the hit loop only
  assigns to `_` and never sets a hit-presence flag); `aegis/retest.py:449-515`
  (`if not source_changed` returns `CANNOT_CONFIRM`; otherwise, when
  `matched` is false, transitions to `FIXED`).
- **Evidence:** In `_fresh_probe()`, `matched` is initialized to `False` and
  never changed, even when `result.output["findings"]` contains the same
  `rule_id`, `sink_fingerprint` and `occurrence`:
  ```python
  matched = False
  ...
  _ = (hit.get("rule_id") == rule_id and ...)
  return {..., "matched": matched}
  ```
  The caller then treats any `probe["matched"] == False` plus
  `source_changed` as a clean retest and transitions the finding to `FIXED`
  (`aegis/retest.py:505-515`). Thus changing an unrelated line in a copy where
  the vulnerable code is still present produces `outcome == "FIXED"` and status
  `FIXED` for a static finding. Existing `tests/test_retest.py:170` only tests
  an unfixed copy with **unchanged** source (`SOURCE_UNCHANGED`), so it does not
  cover this path.
- **Why it matters:** This violates the core clean-retest contract (`FIXED`
  requires the issue to no longer reproduce) and can hide a live vulnerability
  as fixed. It is worse than the original static-validation overstatement
  because it creates a false `FIXED` outcome and a false claim in reports.
- **Required fix:** Distinguish three states in `_fresh_probe()`: hit present,
  hit absent, probe failed. A static hit must never be `matched=True`
  (independent proof), but it must be reported as `hit_present=True` so the
  caller does not treat it as fixed. If the hit is still present without a
  genuinely independent dynamic probe, return `CANNOT_CONFIRM` (for example
  `STATIC_HIT_STILL_PRESENT`/`NO_DYNAMIC_PROBE`), never `FIXED`; only a changed
  source tree with the hit absent (and all existing environment checks passing)
  may reach `FIXED`. Keep static probes non-matching for `VALIDATED` and add a
  regression test that edits an unrelated line while the finding remains and
  asserts status is not `FIXED` and outcome is `CANNOT_CONFIRM` (or another
  explicit non-fixed outcome).
- **Acceptance check:** The new changed-source-still-vulnerable retest test
  fails before the fix and passes after it; all `tests.test_retest` tests pass;
  no static code.scan path can transition a finding to `VALIDATED` or `FIXED`
  from a static-only probe.

### V4R3-A-2 — Medium — Remediation sandbox failure/timeout regression test is missing

- **Where:** `tests/test_parser_isolation.py:68-72`
  (`test_remediation_uses_sandboxed_scanner_not_trusted_parser` only checks
  missing module attributes and callable `sandboxed_scan_text`);
  `aegis/remediation.py:425-470` (`_behavior_spec` sandbox call);
  `docs/reviews/v4-wave-1-round-2-fixes.md:33-36` (claims remediation scanner
  isolation and cites the parser test).
- **Evidence:** Round-2 acceptance required a remediation regression test that
  simulates parser timeout/crash and proves the worker survives and remediation
  fails closed. No test in `tests/test_remediation.py` or
  `tests/test_parser_isolation.py` drives `RemediationWorker.generate()` with a
  timed-out/crashed sandbox child or asserts `RemediationError` codes
  `PARSER_TIMEOUT`/`PARSER_SANDBOX_FAILED` on the remediation path. The code
  also calls `sandboxed_scan_text()` at `aegis/remediation.py:1094,1149` and
  may propagate uncaught `ToolError` rather than a remediation error; that
  behavior is not tested.
- **Why it matters:** The parser-isolation claim for remediation is only
  attribute-level; a regression that lets `ToolError` escape or kills the
  worker could go unnoticed. The round-2 acceptance check is not met.
- **Required fix:** Add remediation-level tests mocking the parser sandbox
  timeout and crash and asserting the worker survives, remediation fails closed
  with a documented error, and no `FIXED`/`FIX_READY` transition occurs. Wrap
  scanner errors consistently in `RemediationError` if needed.
- **Acceptance check:** New timeout/crash remediation tests pass; existing
  remediation/e2e remediation tests still pass; no trusted-process parser call
  is reintroduced.

### V4R3-A-3 — Low — Committed round-2 fix record contains malformed tool-call markup

- **Where:** `docs/reviews/v4-wave-1-round-2-fixes.md:78-79`.
- **Evidence:** The file ends with literal stray markup:
  ```
  78: <｜DSML｜ calls>
  79: <｜DSML｜ invoke name="run_terminal_command">
  ```
  after the "Checks run" section.
- **Why it matters:** Review/fix records are audit evidence; malformed tool
  output pasted into a committed record reduces trust and looks like corruption.
  It does not affect code behavior.
- **Required fix:** Remove the stray lines and ensure the record ends cleanly
  after the verification section.
- **Acceptance check:** `tail -5 docs/reviews/v4-wave-1-round-2-fixes.md` has no
  tool markup; release-artifact/docs tests pass.

### V4R3-A-4 — Medium — V4-03 rootless/container/Linux adversarial acceptance remains open

- **Where:** `docs/ROADMAP_V4.md:220-236` (V4-03 acceptance requires Linux CI
  seccomp/rootless fail-closed and adversarial tests), `docs/ROADMAP_V4.md:668`
  and `docs/reviews/v4-wave-1-round-2-fixes.md:58-64` (open cap admitted);
  `aegis/sandbox.py` rootless helper remains library-only.
- **Evidence:** The only new real-Linux test is the startup
  `probe_sandbox_isolation` self-test in `tests/test_v4_runtime_hardening.py`
  (skips when unavailable); no automated adversarial/escape/blocked-syscall
  suite runs, rootless Podman/gVisor/container runner is not wired into shipped
  callers, and AppArmor/SELinux is absent. The fix record explicitly says V4-03
  is not complete and Wave 1 cannot close on this cap.
- **Why it matters:** Production isolation remains unproven against escape and
  resource-exhaustion paths, and the roadmap's V4-03 acceptance check cannot be
  marked met. Leaving a Medium cap open means the critic loop's stop rule is not
  satisfied (a cap is not production ready).
- **Required fix:** Wire/document the rootless/container runner path as the
  production execution path where available; add Linux CI adversarial tests
  (blocked syscalls, escape attempts, secret reads, DNS rebinding, resource
  exhaustion, cleanup) and record passing run evidence; add AppArmor/SELinux
  profiles or explicitly scope them out with a documented risk acceptance.
- **Acceptance check:** Real Linux CI job runs adversarial tests and passes;
  production mode cannot start with an unavailable isolation backend; V4-03
  acceptance evidence is recorded with run IDs/artifacts. If this cannot be run
  in this environment, keep V4-03 open — do not claim closure.

## 3. What was NOT verified

- Full Python suite on `4786246d` was not rerun here; the reported 250-test
  combined targeted run and this critic's 110-test targeted run were checked.
- Live PostgreSQL fresh-schema test skipped locally (no PostgreSQL/psycopg);
  migration discovery/strictness tests ran without a server.
- Rootless Podman/gVisor/container runner, AppArmor/SELinux, real Docker/K8s,
  native `cryptography` runtime, and real external targets were not run.
- No end-to-end changed-source-still-vulnerable retest scenario was run before
  this review; V4R3-A-1 is proven from code (`aegis/retest.py:148-169,449-515`).

## 4. Verdict

CHANGES REQUIRED
