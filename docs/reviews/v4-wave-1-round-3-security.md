# V4 Wave 1 — Round 3 Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent Security Architecture critic (did
not implement V4 code or fixes). Scope: local HEAD
`4786246d243f753f7c6269aaa75a51442f902884` (clean tree) over base `3ae4344a`,
including `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`,
`docs/ARCHITECTURE_V4_ADDENDUM.md`, the round-1/round-2 review and fix records,
and the V4 code diff. Checks re-run by this reviewer:
`python3 -m unittest tests.test_parser_isolation tests.test_v4_runtime_hardening tests.test_retest tests.test_agents tests.test_pgstore tests.test_job_fence`
-> `Ran 84 tests in 74.758s`, `OK (skipped=8)`. Wrote only this file.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Proof and verification trust boundary | 7/10 | Static `code.scan` and same-action taint no longer validate; only fresh dynamic observations validate. However retest now ignores static re-matches and can mark a still-present static finding `FIXED` after any source change (V4R3-S-1). |
| Retest lifecycle integrity | 4/10 | A changed source tree with the same static rule/sink still firing reaches `FIXED` because `_fresh_probe` always returns `matched=False` for static probes (V4R3-S-1). |
| Sandbox and parser isolation | 7/10 | `code.scan`, remediation source scans and behavior spec parsing run in bounded sandbox children; production preflight runs a real self-test; R0/R1 parsing is no longer in the trusted process. Real Linux adversarial proof/rootless/container/AppArmor remain open (V4R3-S-3). |
| Sandbox test reliability | 5/10 | The new real-Linux probe test skips when the probe itself fails with a `SANDBOX_` detail, so a broken isolation probe can pass as a skip (V4R3-S-2). |
| Data and migrations | 8/10 | Versioned discovery fails closed on an unknown unversioned numeric migration; 0005 is explicit and applied once; fresh-DB test added (skipped without PostgreSQL here). |
| Native crypto and startup preflight | 7/10 | Strict native-crypto mode validation and production preflight are fail-closed; real native `cryptography` runtime and container/K8s execution remain unverified here. |
| Docs, claims and provenance | 7/10 | Historical Wave 2 CI snapshot is distinguished from V4 code changes; caps are labelled. The round-2 fix record contains stray literal tool-call markup at lines 78–79 (V4R3-S-4, Low). |

## 2. Findings

### V4R3-S-1 — High — Retest ignores a still-matching static rule and can mark an unfixed finding `FIXED`

- **Where:** `aegis/retest.py:143-170` (`_fresh_probe` sets `matched = False` and
  discards the rule/sink/occurrence comparison at lines 158–163), and
  `aegis/retest.py:449-455` plus the `FIXED` transition at `aegis/retest.py:500-515`.
- **Evidence:** `_fresh_probe` executes a fresh `code.scan` through the broker,
  but for a static hit it intentionally leaves `matched = False`; the comparison
  result is assigned to `_` and discarded. In `retest()`, `if probe["matched"]`
  is therefore false even when the same rule and sink fingerprint still fire.
  The code then only checks `if not source_changed: CANNOT_CONFIRM/SOURCE_UNCHANGED`;
  if `source_changed` is true (for example a comment or any other file in the
  tree changed, changing `source_digest`), it creates the retest wrapper and
  transitions `RETEST_REQUIRED -> FIXED`. A finding whose vulnerability is
  still present can thus be marked `FIXED` merely because the source digest
  changed. The updated test `test_unfixed_copy_static_probe_cannot_confirm`
  covers only the unchanged-tree path (`tests/test_retest.py:170-185`) and
  does not cover a changed tree with a matching static hit.
- **Why it matters:** `FIXED` is a closed lifecycle state used for reports and
  remediation claims. A user or tool can keep the vulnerable pattern and make
  an unrelated source edit; retest then closes the finding as fixed. This
  violates the fail-closed retest invariant and the V4-02 rule that static
  corroboration is not dynamic proof.
- **Required fix:** Preserve a separate `static_matched` flag from `_fresh_probe`.
  If `static_matched` is true, never enter the clean/`FIXED` path: return a
  non-confirmed outcome (for example `CANNOT_CONFIRM` with reason
  `STATIC_RULE_STILL_PRESENT`, or a clearly named corroborated-still-present
  outcome) and keep the finding open/retest-required. Only a genuinely
  independent dynamic action may confirm `STILL_REPRODUCIBLE`; only a clean
  result with no matching static hit (plus changed source and environment
  checks) may reach `FIXED`. Add a regression test where the vulnerable source
  is changed (comment/unrelated line) while the same rule/sink still matches,
  and assert the finding is not `FIXED`.
- **Acceptance check:** Test with changed source + same static hit produces
  `CANNOT_CONFIRM`/non-`FIXED` and records the probe evidence; existing clean
  fixed and unchanged-source tests still pass; full retest suite passes.

### V4R3-S-2 — Medium — Real Linux sandbox probe test skips when the probe fails

- **Where:** `tests/test_v4_runtime_hardening.py:91-103`, especially lines
  99–101: `if not ok and "SANDBOX_" in detail: self.skipTest(...)`.
- **Evidence:** On a Linux host with `unshare` and `seccomp_available()` true,
  if `probe_sandbox_isolation()` returns `(False, "SANDBOX_SELFTEST_FAILED..."`
  or `(False, "SANDBOX_WEAK...")`, the test calls `skipTest` instead of failing
  `assertTrue(ok, detail)`. A regression in the namespace/seccomp probe or a
  production-host misconfiguration would show up as a skipped test, not a
  failure.
- **Why it matters:** The test is the only automated real-execution check for
  the new preflight self-test; skipping on a failed probe hides exactly the
  security failure it is meant to catch. It weakens the V4-03 acceptance
  evidence.
- **Required fix:** Skip only when the host cannot support the test
  (non-Linux, missing `unshare`, or `seccomp_available()` false). When the
  probe runs, assert `ok` is true; if a container blocks namespace creation,
  use an explicit documented env opt-out or record the cap in the review/fix
  record, not a silent failure-to-skip conversion. Keep the mocked unit tests
  in addition to this real test.
- **Acceptance check:** Simulating `probe_sandbox_isolation -> (False,
  "SANDBOX_SELFTEST_FAILED:...")` makes the test fail, while non-Linux or
  missing-seccomp hosts skip with an explicit reason.

### V4R3-S-3 — Medium — V4-03 acceptance still open: rootless/container backend, AppArmor/SELinux and Linux CI adversarial proof

- **Where:** `docs/ROADMAP_V4.md` V4-03 acceptance checks and current status;
  `docs/reviews/v4-wave-1-round-2-fixes.md` "Remaining open cap";
  `aegis/sandbox.py:100-175` (probe checks marker + one blocked `mount` call);
  no CI job or test exercises rootless Podman/gVisor, AppArmor/SELinux, a
  container/K8s deployment, or a broad adversarial syscall/resource-exhaustion
  suite.
- **Evidence:** The fix record explicitly leaves rootless Podman/gVisor /
  container runner wiring, AppArmor/SELinux, real Docker/K8s/native-crypto
  execution and broad Linux CI adversarial tests open. The new self-test only
  checks a copied marker and EPERM on one blocked syscall; parser timeout/crash
  tests mock `run_sandboxed`. The roadmap and status honestly label this cap
  and do not claim production readiness, but V4-03's acceptance checks remain
  unmet.
- **Why it matters:** The remaining isolation surface is a stated V4-03
  requirement; closing Wave 1 on mocked/partial sandbox evidence would make a
  production security claim depend on unverified host behavior. This is a
  carried Medium finding from round 2, still open after fix round 2.
- **Required fix:** Wire/document the rootless Podman/gVisor/container runner
  path where available (fail closed otherwise), add a Linux CI job that runs
  the real preflight and adversarial blocked-syscall/escape/secret-read/
  resource-exhaustion tests with cleanup checks, and add AppArmor/SELinux
  configuration or an explicit documented cap with owner and CI gate. Until
  then keep V4-03/V4 Wave 1 open and do not remove the cap from the roadmap.
- **Acceptance check:** Linux CI evidence shows passing real sandbox preflight
  plus adversarial tests and rootless/container path behavior; non-Linux skips
  are explicit; the roadmap acceptance check is either satisfied with run
  evidence or the item remains explicitly capped/open.

### V4R3-S-4 — Low — Round-2 fix record contains stray literal tool-call markup

- **Where:** `docs/reviews/v4-wave-1-round-2-fixes.md:78-79` contains trailing
  literal `<｜DSML｜ calls>` / `<｜DSML｜ invoke name="run_terminal_command">`
  lines after the "Not verified here" section.
- **Evidence:** `tail -20 docs/reviews/v4-wave-1-round-2-fixes.md` shows the
  stray markup committed in the record. It is not executable and does not
  alter code behavior, but it corrupts the review record and could confuse a
  reviewer or parser.
- **Required fix:** Remove the two stray lines from the fix record and add a
  lightweight doc check if useful to reject literal tool markup in review
  files.
- **Acceptance check:** `tail` of the fix record ends with the intended
  "Not verified here" text; no literal tool-call markup remains under
  `docs/reviews/`.

## 3. What was NOT verified

- Full Python suite on HEAD `4786246d` was not rerun by this critic; focused
  security/retest/parser/migration suites ran 84 tests OK (8 skipped).
- Live PostgreSQL fresh-schema test, native `cryptography` runtime, real
  Docker/K8s, rootless Podman/gVisor/AppArmor/SELinux and broad Linux
  adversarial syscall/escape behavior were not run here.
- No external targets, live LLM/GitHub/Neo4j adapters, browser driver or
  comparative benchmark were run.
- The round-3 sibling product/assurance reviews are separate records and were
  not used as evidence here.

## 4. Verdict

CHANGES REQUIRED
