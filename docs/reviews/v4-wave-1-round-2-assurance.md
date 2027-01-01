# V4 Wave 1 — Round 2 Correctness & Assurance Review

Date: 2027-01-01. Reviewer: fresh independent Correctness & Assurance critic
(did not implement V4 code or fixes). Scope: local HEAD
`03f9e1bee21bfc1d94495bb3d48a44a872dd1adb` (clean tree) over base
`3ae4344a14ea38024f33883cc1947a83ab6d2419`, including `docs/ROADMAP_V4.md`,
`docs/EXPERTS_V4.md`, `docs/ARCHITECTURE_V4_ADDENDUM.md`,
`docs/reviews/v4-wave-1-round-1-{security,assurance,product}.md`,
`docs/reviews/v4-wave-1-round-1-fixes.md`, README/docs truth updates, the
V4-02 verification contract change, V4-03 runtime/parser isolation, V4-04
migration discovery and the related tests.

Reported and re-checked checks: the fix record reports 112 targeted tests OK
(8 skipped) and 230/105 focused V4-02 tests OK; a full suite on the consolidated
fix tree was not completed. This critic ran `python3 -m unittest
tests.test_retest tests.test_agents tests.test_e2e tests.test_runner
tests.test_release_artifacts` -> `Ran 93 tests in 70.983s`, `OK`.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| V4-02 proof/verification semantics | 7/10 | Static self-matches now stay `TRIAGE`/`CORROBORATED` with `RULE_RECONFIRMED`, and taint/HTTP second signals can validate; however the retest probe has a static-only bypass (V4R2-A-2). |
| Evidence and lifecycle integrity | 7/10 | Trusted `record_proof`/two-actor checks and runner/report split look consistent; remediation and retest assumptions were updated, but retest still lacks a second-signal requirement for counterpart-less rules. |
| V4-03 parser isolation | 4/10 | `code.scan` now uses a sandbox child and production preflight runs a real self-test, but `aegis/remediation.py` still calls `scan_text`/`ast.parse` on untrusted source in the trusted worker (V4R2-A-1). |
| V4-03 sandbox adversarial evidence | 4/10 | Tests mock `probe_sandbox_isolation`/`run_sandboxed`; no automated Linux test proves blocked syscalls, escape attempts or resource exhaustion; rootless/container/AppArmor caps remain open (V4R2-A-4). |
| V4-04 migration correctness | 6/10 | Versioned discovery excludes unversioned 0005 and a fresh-schema PostgreSQL test is added (skipped locally), but discovery silently drops numeric SQL files without an exact uppercase marker (V4R2-A-3). |
| Test quality and honesty | 7/10 | Tests cover the new corroboration/taint split and parser failure modes without deleting assertions; full-suite rerun and live PostgreSQL remain unverified here. |

## 2. Findings

### V4R2-A-1 — High — Untrusted R0/R1 parsing still runs in the trusted worker through remediation

- **Where:** `aegis/remediation.py:40` (`from .tools import scan_text`),
  `aegis/remediation.py:359` (`ast.parse(new_text)` in `_behavior_spec`),
  `aegis/remediation.py:1039` (`old_hits = scan_text(original_text)`),
  `aegis/remediation.py:1094` (`new_hits = scan_text(new_text)`);
  `docs/ROADMAP_V4.md:193-201,220-236`; `docs/reviews/v4-wave-1-round-1-fixes.md`
  "Open cap" (remediation scanner hook).
- **Evidence:** The round-1 fix moved `code.scan` parsing into
  `_sandboxed_scan_text()` in `aegis/tools.py`, but the remediation path
  still parses untrusted source text directly in the trusted worker process.
  The fix record itself lists this as an open cap. This violates the V4-03
  acceptance check "no untrusted R0/R1 parsing runs in the trusted process" and
  "a parser crash or resource exhaustion cannot take down the worker".
- **Why it matters:** Remediation runs on repository files that may be
  attacker-controlled. A malicious file that crashes or exhausts the parser
  during `RemediationWorker.generate()` can terminate the trusted worker
  process, defeating the isolation added for `code.scan`. The isolation
  boundary is also inconsistent across tools that scan the same untrusted
  source.
- **Required fix:** Route remediation's `scan_text` and `ast.parse`
  (`_behavior_spec` and any other source parsing) through the same bounded
  sandboxed scanner/helper used by `code.scan` (or a new sandboxed
  `scan_text` interface exposed by the parser sandbox). Production must fail
  closed when the parser sandbox is unavailable; timeout/crash/invalid output
  must become a remediation error without killing the worker. Add a
  remediation regression test that simulates parser timeout/crash and proves
  the worker survives and remediation fails closed.
- **Acceptance check:** No in-process `scan_text`/`ast.parse` of untrusted
  source remains in `aegis/remediation.py`; the new remediation crash/timeout
  test passes; existing remediation/regression-gate tests pass.

### V4R2-A-2 — Medium — Retest static probe still confirms counterpart-less rules from a single static match

- **Where:** `aegis/retest.py:160-188` (`counterpart =
  second_signal_rules.get(rule_id)`; `if counterpart is None: matched = True;
  break`); `aegis/retest.py:441-451` (`STILL_REPRODUCIBLE` transitions
  `RETEST_REQUIRED` to `VALIDATED` with proof at least `REPRODUCED`);
  `docs/ARCHITECTURE_V4_ADDENDUM.md` §1-2 (retest static probes require the
  same independent second signal); `docs/ROADMAP_V4.md` V4-02.
- **Evidence:** For any `rule_id` not in `second_signal_rules` (for example
  `AEGIS-SECRET-001`, `AEGIS-DEBUG-001`, or another static-only rule), the
  fresh probe sets `matched = True` as soon as the same rule/sink/occurrence
  matches, without any taint or dynamic second signal. The retest flow then
  can transition the finding to `VALIDATED` with `REPRODUCED`. This directly
  contradicts the addendum sentence "Retest static probes require the same
  independent second signal before a `STILL_REPRODUCIBLE` confirmation" and
  reopens the static-self-match proof overstatement for those rules.
- **Why it matters:** A finding in `RETEST_REQUIRED` (for example a
  rediscovered/legacy finding or one moved by an operator path) can be
  re-validated from a single static `code.scan` probe, producing `VALIDATED` /
  `REPRODUCED` without independent second evidence. The contract must fail
  closed regardless of how the finding reached retest.
- **Required fix:** In `_fresh_probe`, never set `matched = True` when
  `counterpart is None`; require the counterpart hit on the same line for
  static rules, or return a distinct non-matching/failed result (for example
  `NO_SECOND_SIGNAL`) for static-only rules. Keep HTTP/dynamic findings on
  their existing path. Add a regression test that places a static-only rule in
  `RETEST_REQUIRED` and proves retest cannot confirm `VALIDATED`, while a
  paired taint/rule case still validates.
- **Acceptance check:** The new static-only retest regression test passes;
  existing retest tests still pass; retest cannot produce `VALIDATED` /
  `REPRODUCED` from a single static match for any rule without a second
  signal.

### V4R2-A-3 — Medium — Migration discovery silently skips numeric SQL files without the exact uppercase marker

- **Where:** `aegis/pgstore.py:56-68`
  (`if "INSERT INTO schema_migrations" not in sql: continue`);
  `docs/ROADMAP_V4.md` V4-04 required work/acceptance; `migrations/0005_audit_gaps_append_only.sql`.
- **Evidence:** Discovery filters every `NNNN_*.sql` file by the exact
  substring `"INSERT INTO schema_migrations"`. A future versioned migration
  written with lowercase/keyword line breaks, or one that forgets the
  insert, is silently excluded from `_MIGRATIONS` and `_ensure_schema` instead
  of failing closed. This is the same class as Review A `DEF-01` (standalone
  Python worker missing schema objects), and it differs from the Go
  control plane's `migrationFiles` discovery, which includes all `.sql` files.
- **Why it matters:** A new migration can be silently skipped on fresh
  PostgreSQL startup, leaving tables/columns/triggers missing while the
  process reports success. The current discovery test only covers the existing
  uppercase files and 0005 exclusion, so it would not catch the drift.
- **Required fix:** Use an explicit versioned/unversioned contract instead of
  a case-sensitive substring heuristic: require each numeric migration file
  to declare its `schema_migrations` version (accepting whitespace/case or a
  documented header), explicitly allowlist `0005_audit_gaps_append_only.sql`
  as the single unversioned guard, and fail closed with a clear
  `MIGRATION_VERSION_MISSING`/`MIGRATION_UNVERSIONED` error for any other
  unrecognized numeric migration. Add a temporary-directory test with a
  malformed/lowercase versioned migration proving fail-closed behavior and a
  0005-only case proving it is excluded from the ordered loop.
- **Acceptance check:** Existing discovery/fresh-schema tests pass; an
  unrecognized numeric migration cannot be silently skipped; 0005 is applied
  once by the explicit guard.

### V4R2-A-4 — Medium — Sandbox acceptance still lacks automated real-Linux adversarial proof

- **Where:** `tests/test_v4_runtime_hardening.py:70-88` (mocks
  `aegis.sandbox.probe_sandbox_isolation`); `tests/test_parser_isolation.py`
  (mocks `aegis.sandbox.run_sandboxed` for timeout/crash/unavailable);
  `aegis/sandbox.py:100-175`; `docs/ROADMAP_V4.md` V4-03 acceptance checks
  ("Linux CI exercises seccomp and rootless/gVisor fail-closed behavior;
  blocked syscalls and cleanup are proven by adversarial tests"); fix record
  open caps.
- **Evidence:** The production preflight self-test (`probe_sandbox_isolation`)
  is mocked in every automated test; the only real execution reported is a
  manual probe by the implementer (`(True, 'AEGIS_SANDBOX_OK')`). Parser
  timeout/crash tests mock `run_sandboxed` rather than feeding an actual
  resource-exhaustion or crash input. Rootless Podman/gVisor, AppArmor/SELinux,
  and real Linux CI adversarial syscall/escape tests are still absent. The
  roadmap and fix record honestly list these as open caps, so they are not
  hidden, but V4-03 cannot close while its acceptance checks are unmet.
- **Why it matters:** Presence-check and mocked preflight tests do not prove
  the seccomp profile or namespace isolation works on the production image; a
  regression in `probe_sandbox_isolation` or the seccomp filter would not be
  caught by the current suite. The production claim remains dependent on
  manual observation and unverified host behavior.
- **Required fix:** Add a Linux CI test (skipped with an explicit reason on
  non-Linux) that executes `probe_sandbox_isolation()` for real and asserts
  the marker/EPERM result, plus adversarial tests for a blocked syscall and a
  parser resource-exhaustion/crash input that verify cleanup and that the
  worker stays alive. Wire/document the rootless/container runner path or keep
  the cap recorded and do not close Wave 1 until CI proves it.
- **Acceptance check:** Linux CI runs the real probe and adversarial tests
  with passing evidence; non-Linux skips are explicit; mock-only coverage is
  supplemented, not replaced; the roadmap status remains open until these run.

## 3. What was NOT verified

- Live PostgreSQL fresh-schema test (skipped without PostgreSQL/psycopg in
  this VM), native `cryptography` runtime, real Docker/K8s, rootless
  Podman/gVisor/AppArmor/SELinux, and real Linux seccomp adversarial behavior
  were not verified here.
- A full Python suite rerun on the consolidated fix tree was not run by this
  critic; only the 93-test focused subset above was run. The fix record
  reports 112 targeted tests OK (8 skipped) and 230/105 V4-02 tests OK.
- No external targets, live providers, Neo4j/GitHub, browser driver, or
  comparative benchmark were run.

## 4. Verdict

CHANGES REQUIRED
