# V4 Wave 1 — Round 2 Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent Security Architecture critic (did
not implement V4 code or fixes). Scope: local HEAD
`03f9e1bee21bfc1d94495bb3d48a44a872dd1adb` (clean tree) over base `3ae4344a`,
including `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`,
`docs/ARCHITECTURE_V4_ADDENDUM.md`, the round-1 records/fix record, and the
three 2027-01-01 ZIP review dashboards under `/tmp/zips`. Round-1 checks were
re-run from the repo state: `python3 -m unittest tests.test_truncation_visibility
tests.test_pgstore tests.test_job_fence tests.test_parser_isolation
tests.test_v4_runtime_hardening tests.test_release_artifacts` -> 112 tests OK
(8 skipped). Wrote only this file.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Proof and verification trust boundary | 5/10 | Static self-match no longer validates, but a same-action taint+regex static match still reaches `VALIDATED`/`REPRODUCED` without dynamic evidence (V4R2-S-1). |
| Native crypto and production preflight | 7/10 | Strict native-crypto preflight and image/pin checks exist; real native runtime is still unverified here. |
| Sandbox and parser isolation | 6/10 | `code.scan` parsing is sandboxed with fail-closed production behavior and a real self-test; remediation still parses untrusted source in the trusted worker (V4R2-S-2), and rootless/container/AppArmor/adversarial CI remain open (V4R2-S-4). |
| Data and migrations | 6/10 | Versioned discovery now applies `0001`..`0004` and excludes `0005` from the version loop; the substring filter silently skips a future `.sql` file that omits the version row (V4R2-S-3). |
| Secrets and configuration | 8/10 | No secret handling regression; production modes fail closed and K8s host namespaces are disabled. |
| Docs and security claims | 6/10 | Caps are mostly labelled honestly, but V4-02 is described as "implemented" while the remaining static-promotion issue contradicts the proof-truth acceptance check. |

## 2. Findings

### V4R2-S-1 — High — Same-action static taint+regex promotion still overstates `VALIDATED`/`REPRODUCED`

- **Where:** `aegis/agents.py:963-978` (`_SECOND_SIGNAL_RULES`),
  `aegis/agents.py:1053-1067` (`_has_second_signal`),
  `aegis/agents.py:1122-1136` (`ctx.findings.transition(... VALIDATED,
  proof_level=REPRODUCED ...)`); `docs/ARCHITECTURE_V4_ADDENDUM.md:18-25`;
  `docs/ROADMAP_V4.md:659-661`; `README.md:36`.
- **Evidence:** After one fresh `code.scan` action, `VerifierAgent` checks whether
  the *same output list* contains a mapped taint rule on the same line. If so it
  calls `FindingService.transition(..., FindingStatus.VALIDATED.value,
  proof_level=ProofLevel.REPRODUCED.value, verification_evidence_refs=
  [exec_res.evidence_id], verification_action_id=action.id)`. Both signals are
  static analyses of the same untrusted file in the same action/evidence
  artifact; no separate action, actor, execution, or dynamic oracle produces
  the second evidence. `tests/test_e2e.py` now asserts these static rules are
  `VALIDATED`/`REPRODUCED`.
- **Why it matters:** AGENTS.md rule 4 requires new evidence from a different
  action and proof `>= REPRODUCED` before `VALIDATED`, and `REPRODUCED` means
  observed reproduction, not two static regex/taint matches on attacker-
  controlled text. An attacker can craft a source line that triggers both a
  regex rule and its taint rule to obtain `VALIDATED`/`REPRODUCED` with zero
  target interaction. This leaves the Review B High finding ("`REPRODUCED` is a
  self-match, not proof") partially unresolved under a different name, and the
  docs/roadmap currently call V4-02 implemented.
- **Required fix:** Do not promote to `VALIDATED`/`REPRODUCED` from two static
  signals in the same `code.scan` action. Keep the taint second signal as
  `CORROBORATED`/lower confidence, or require a genuinely separate action and
  evidence artifact (for example an independent dynamic/loopback validator or
  a distinct verifier action whose evidence is not the discovery/scanner
  output) before `VALIDATED`. Update `_SECOND_SIGNAL_RULES`, `_has_second_signal`,
  runner/report/benchmark/remediation/retest expectations, the addendum,
  README/roadmap status, and tests together.
- **Acceptance check:** A static-only input (including one that triggers both
  regex and taint rules on the same line) cannot reach `VALIDATED` or proof
  `REPRODUCED`; a test proves the lower label; any `VALIDATED` path requires a
  separate action/evidence reference; proof/two-actor checks remain unchanged.

### V4R2-S-2 — High — Remediation still parses untrusted source in the trusted worker

- **Where:** `aegis/remediation.py:40` (`from .tools import scan_text`),
  `aegis/remediation.py:359` (`tree = ast.parse(new_text)`),
  `aegis/remediation.py:1039` (`old_hits = scan_text(original_text)`),
  `aegis/remediation.py:1094` (`new_hits = scan_text(new_text)`);
  `aegis/tools.py:604-668` (sandboxed scanner exists for `code.scan` only);
  `docs/reviews/v4-wave-1-round-1-fixes.md:44-51` admits this is an open cap.
- **Evidence:** `code.scan` now calls `_sandboxed_scan_text`, but the remediation
  worker still imports and calls `scan_text` directly and calls
  `ast.parse(new_text)` in-process in the trusted worker process. The fix record
  lists this as a follow-up rather than a fixed item.
- **Why it matters:** Remediation operates on an untrusted repository copy and
  generated patch text. A pathological source/patch can still trigger parser
  recursion, memory/CPU exhaustion or an interpreter crash in the trusted
  worker, violating the V4-03 acceptance check that no untrusted parsing runs in
  the trusted process and a parser failure cannot take down the worker.
- **Required fix:** Route remediation's `ast.parse` and `scan_text` calls through
  the same bounded sandbox child (or a dedicated read-only no-network scanner
  entrypoint), with timeout/output/input bounds, fail-closed production behavior
  and cleanup; keep `ActionBroker`/policy/approval gates unchanged. Add a test
  proving a crashing/exhausting remediation parse cannot kill the worker.
- **Acceptance check:** `grep -n "ast.parse\|scan_text" aegis/remediation.py`
  shows no direct in-process untrusted parsing (or only explicit trusted-input
  paths); a malicious source/patch test fails closed with the worker alive.

### V4R2-S-3 — Medium — Migration discovery silently skips `.sql` files without the version-row substring

- **Where:** `aegis/pgstore.py:42-75` (`_discover_migrations`), especially
  `aegis/pgstore.py:66` (`if "INSERT INTO schema_migrations" not in sql:
  continue`).
- **Evidence:** After fixing the duplicate `0005` application, discovery now
  classifies a migration as versioned only by searching for the literal
  substring `INSERT INTO schema_migrations`. A future migration (or a typo /
  refactor using a different SQL form) that creates tables/columns but omits
  that exact substring is silently skipped instead of failing closed, even
  though `MIGRATION_MISSING`/`MIGRATION_DIR_MISSING` are supposed to catch missing
  migrations.
- **Why it matters:** A standalone Python worker could start with an incomplete
  schema and proceed to write data rather than failing closed, recreating the
  migration-drift class this fix is meant to eliminate.
- **Required fix:** Make the unversioned guard an explicit known exception (for
  example a named allowlist for `0005_audit_gaps_append_only.sql` or a marker
  comment/contract) and fail closed on any other `.sql` file that does not
  follow the versioned migration contract; keep the fresh-DB test covering all
  versioned migrations and the audit trigger.
- **Acceptance check:** An unexpected/unversioned migration file causes a clear
  fail-closed error (not silent skip); `0005` is applied once via the explicit
  guard; discovery tests cover the rejection path.

### V4R2-S-4 — Medium — Rootless/container/gVisor backend and real Linux adversarial proof remain unwired

- **Where:** `aegis/sandbox.py:1112-1246` (`build_rootless_command`,
  `run_rootless_sandboxed` helpers only; not used by shipped callers);
  `aegis/sandbox.py:100-174` (preflight now runs a real unshare+seccomp probe);
  `docs/ROADMAP_V4.md:213-236`, `docs/reviews/v4-wave-1-round-1-fixes.md:54-60`.
- **Evidence:** `ensure_sandbox_ready()` now probes actual `unshare`/seccomp
  behavior and `probe_sandbox_isolation()` passes locally, which fixes the
  binary-presence-only defect. However production callers still use the
  namespace/seccomp path only; rootless Podman/gVisor is a library helper with
  no shipped caller, AppArmor/SELinux are absent, and there is no real Linux CI
  adversarial suite for escape attempts, blocked syscalls, secret reads, DNS
  rebinding or resource exhaustion. The fix record labels these as open caps.
- **Why it matters:** The V4-03 acceptance check explicitly requires Linux CI
  to exercise seccomp and rootless/container fail-closed behavior and prove
  blocked syscalls/cleanup. Until then a production deployment cannot claim the
  stronger isolation path and the escape/resource-exhaustion surface remains
  unproven.
- **Required fix:** Wire/document the rootless Podman/gVisor (or equivalent
  stronger container) production path with fail-closed selection; add real
  Linux CI adversarial tests and capture results; keep unverified labels for
  anything not run.
- **Acceptance check:** Linux CI runs the adversarial suite and proves blocked
  syscalls/cleanup; a deployment cannot select production mode with an
  unavailable stronger backend without failing closed; docs clearly distinguish
  verified vs unverified paths.

### V4R2-S-5 — Low — Sandbox self-test hardcodes `/usr/bin/python3` while parser uses `sys.executable`

- **Where:** `aegis/sandbox.py:121-122`; `aegis/tools.py:639-640`.
- **Evidence:** `probe_sandbox_isolation()` invokes `/usr/bin/python3`; the
  sandboxed scanner invokes `sys.executable or "/usr/bin/python3"`. In a
  production venv/image where `sys.executable` is elsewhere or `/usr/bin/python3`
  is absent, startup can fail closed unnecessarily or probe a different
  interpreter than the parser uses.
- **Why it matters:** Availability/consistency issue, not a bypass; fail-closed
  behavior prevents silent weakness. Use the running interpreter for the
  self-test or document the pinned interpreter contract.
- **Required fix (optional):** Use `sys.executable` (with a documented fallback)
  in the self-test and parser; keep fail-closed behavior.

## 3. What was NOT verified

- Live PostgreSQL fresh-schema test/CI (skipped without PostgreSQL/psycopg in
  this VM); Docker/K8s image builds, rootless Podman/gVisor, AppArmor/SELinux,
  and native `cryptography` runtime execution.
- Real Linux CI adversarial escape/blocked-syscall/secret-read/DNS-rebinding/
  resource-exhaustion suite; the self-test was run locally only.
- Dynamic target execution and external providers (out of scope; tests use
  loopback only).
- Full Python suite on the consolidated fix tree was not rerun by this reviewer;
  the 112-test targeted run above passed.

## 4. Verdict

CHANGES REQUIRED
