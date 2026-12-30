# Cerebrus — AEGIS v2 Wave 4 — Correctness & Assurance Critic — Round 1

Date: 2026-12-30
Scope: V2-11, V2-12, V2-13, V2-14, V2-15 (staged Wave 4 working tree on branch
`freebuff/186f5358ba4d2835c4843a04`).
Reviewer: fresh Correctness & Assurance Critic (did not implement or fix this wave).

## Commands run

- Inspected the staged Wave 4 diff (`git diff --cached --stat`, 90 files) and read
  `docs/ARCHITECTURE_V4.md`, `AGENTS.md`, `docs/EXPERTS_V2.md`,
  `docs/ROADMAP_V2.md`, and the new/changed V2-11..V2-15 code and tests.
- Python targeted run:
  `/opt/homebrew/bin/python3.13 -m unittest tests.test_static_analysis tests.test_behavioral_regression tests.test_proof_plugins tests.test_benchmark_publish tests.test_retention_job tests.test_tenancy_v2 tests.test_fuzz tests.test_compat_upgrade tests.test_scale_chaos tests.test_release_artifacts tests.test_proof tests.test_proof_harness tests.test_forge`
  → `Ran 146 tests`, `FAILED (failures=1, skipped=1)`. The failure is
  `tests.test_fuzz.SecretScanTests.test_clean_repo_has_no_findings` (see ASSUR4-2).
- `tests.test_release_artifacts tests.test_fuzz` rerun → 49 tests, same single
  failure.
- Go: `cd controlplane && go test -count=1 ./...` → all packages pass, exit 0.
- `python3.13 fuzz/run_fuzz.py --seconds 1 --max-cases 500` → exit 0,
  `crashes: []`, `ok: true`.
- `python3.13 scripts/scan_secrets.py` → exit 1, 1 finding in
  `docs/reviews/v2-wave-4-round-1-security.md:96` (see ASSUR4-2).
- Retention repro: built two artifacts sharing one content-addressed blob,
  corrupted the newer artifact's metadata JSON, ran `retention_plan()` →
  `skipped_invalid: 1` **and** raw/redacted blob candidates were still emitted
  (see ASSUR4-1).
- `python3.13 benchmarks/publish_result.py --check releases/benchmarks/v2.0.0-rc.0/local-lab-smoke-0693437.json`
  → exit 0, `valid: true`, SHA-256 matches sidecar.
- Full Python suite was not re-run by this critic; the earlier orchestrator run
  had `Ran 1061 tests` before the Round 1 review records existed. No Python or Go
  test was weakened; existing proof/harness/forge tests were extended.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Proof contract and trusted gating | 7/10 | Harness evidence now carries contract fields and a recomputed observable hash; failed cleanup/tampered contracts are rejected; `proof.lab_demo` only declares metadata externally. |
| AST static rules | 7/10 | New `AEGIS-AST-*` rules are deterministic, syntax errors fail closed, and lab counts are unchanged; weak-hash rule is broad and AST parses non-Python text opportunistically. |
| Regression test / fix loop | 6/10 | Fail-before/pass-after is enforced and unsupported rules reject; generated tests still assert source text, not behavior, and the specialist proposal is not sandbox-tested. |
| Draft-PR retry idempotency | 7/10 | Local and loopback-fake GitHub retries return the same draft PR and never merge; live GitHub remains an explicit unverified cap. |
| Benchmark publisher / frozen result | 8/10 | Schema, recomputed summaries, track separation, checksum and no-overwrite checks pass; partial-write cleanup is missing on non-race sidecar failures. |
| SSE tickets / metrics / MFA | 7/10 | Ticket single-use, expiry, binding and metrics auth pass Go tests; secret generation fallback is not fail-closed and MFA confirm is not atomic. |
| Tenancy isolation | 8/10 | REST/SSE/GraphQL + Python memory/graph/evidence tenant tests pass; default local viewer still puts a token in the URL query string. |
| Retention / key rotation | 5/10 | Scripts are safe by default and tested, but a corrupt/symlinked meta file can cause deletion of a shared blob still referenced by that artifact. |
| Fuzz / supply chain / compatibility | 6/10 | Bounded fuzz, compat fixtures, coverage gate and workflows exist; the secret scan currently fails on the new review doc and fuzz error classification is narrower than documented. |
| Chaos / scale drills | 6/10 | 7/7 local SQLite/forge scenarios pass and numbers are real; the "mid-execution" approval scenario only tests expiry before execution. |
| Docs vs implementation / honesty | 7/10 | Caps are explicit and mostly accurate; README/threat-model lines on SSE `?token=` and no-MFA are stale, and EVALUATION's top status line predates the frozen result. |

## 2. Findings

### ASSUR4-1 — High — Retention plan can delete a shared blob still referenced by a corrupt/symlinked artifact

- **Where:** `aegis/evidence.py:455-505`, `aegis/evidence.py:509-537`,
  `aegis/evidence.py:570-578`; CLI `scripts/retention_job.py` (apply path).
- **Evidence (reproduced):** Create two artifacts sharing the same raw/redacted
  content-addressed blob, age both to 2020, corrupt the second artifact's
  `meta/*.json`, then run `EvidenceStore.retention_plan(now="2026-12-30T00:00:00Z")`.
  Result: `skipped_invalid: 1` **and** `candidates` still contains `meta`,
  `raw` and `redacted` for the first artifact. `meta_file`/`meta_dir` symlink or
  invalid metadata paths take the same `continue` path at lines 456-485.
- **Why it matters:** The docstring promises planning "fails closed on
  symlinks, unreadable metadata and paths outside the store root", and the
  retention contract says a shared blob stays until the **newest referencing
  artifact** has expired. When a referencing artifact's metadata is unreadable,
  its creation time and blob references are dropped from `blobs[key]`, so the
  blob's "newest" timestamp can fall back to an older artifact and
  `--apply --yes` deletes a blob that the unreadable artifact still needs.
  That is irreversible evidence loss on the deletion path.
- **Required fix:** Fail closed in `retention_plan`: if any in-scope metadata
  entry in an engagement cannot be read/validated (or is a symlink), do not emit
  blob or meta deletion candidates for that engagement (or block the whole plan)
  until the metadata is repaired; report the skipped entries and reason codes in
  the plan so the operator can act. Add a regression test where a corrupt newer
  metadata file keeps the shared blob out of `candidates` (and `apply_retention`
  does not delete it).
- **Acceptance check:** The repro above returns no `raw`/`redacted` candidate for
  the shared blob while `skipped_invalid > 0`; a symlinked metadata entry has
  the same fail-closed behavior; existing retention tests still pass.

### ASSUR4-2 — High — Required secret scan and full test suite fail on the new Round 1 review record

- **Where:** `docs/reviews/v2-wave-4-round-1-security.md:96` (literal private-key
  header marker in prose); `scripts/scan_secrets.py` `private-key` pattern;
  `tests/test_fuzz.py:118-121`.
- **Evidence (reproduced):**
  `/opt/homebrew/bin/python3.13 -m unittest tests.test_fuzz.SecretScanTests.test_clean_repo_has_no_findings`
  → failure with finding `private-key`, path
  `docs/reviews/v2-wave-4-round-1-security.md`, line 96.
  `/opt/homebrew/bin/python3.13 scripts/scan_secrets.py` → `count: 1`, `ok: false`,
  exit 1.
- **Why it matters:** Round 1 review records are part of the wave tree and will
  be committed. The required full suite and the CI `secret-scan` job fail on the
  merged tree even though the matched text is a documentation example, not a
  real key. This also blocks any clean "all checks green" claim for Wave 4.
- **Required fix:** Remove the literal key-header marker from the review text
  (describe it in words), or add a narrow, documented exception for that exact
  documentation line without weakening detection of real keys. Re-run
  `scripts/scan_secrets.py` and `tests.test_fuzz` on the final tree.
- **Acceptance check:** Both commands pass on the committed tree with 0 findings
  and no weakened secret pattern; adding a real key-like fixture still fails.

### ASSUR4-3 — Medium — Generated "behavioral" regression test only asserts normalized source text

- **Where:** `aegis/remediation.py:643-673` (`_regression_test`), called at
  `aegis/remediation.py:855-900`.
- **Evidence:** The generated test `test_fix_is_present` reads the target file,
  builds `normalized` lines, asserts the old sink string is absent and the fixed
  line string is present; for SECRET/XSS it additionally asserts an environment
  variable name or `html.escape` substring. It never imports or executes the
  patched code. The new fail-on-original/pass-on-patched check only proves that
  the string assertions are false before and true after the line edit.
- **Why it matters:** V2-11 acceptance requires behavioral regression tests that
  fail on the original target and pass on a clean patched rebuild **for the same
  behavioral reason**. A source-text assertion can pass when the vulnerable
  behavior remains (for example an unused escaped variable, a different sink, or
  a broken edit) and fails for formatting reasons. `docs/ARCHITECTURE_V4.md`
  describes fail-before/pass-after but the implementation/docs should not present
  this as a behavioral test without an explicit cap.
- **Required fix:** Where the fixer supports it, generate/run a behavioral test
  that exercises the patched code path or a faithful unit of its behavior in the
  sandbox (with a concrete input/output assertion for the finding reason), or
  explicitly record this as a Wave 4 cap in the roadmap/docs and rename the
  verification field/claim so it is not labeled behavioral. Keep the existing
  fail-before/pass-after gate.
- **Acceptance check:** At least one supported fixer has a test that fails on the
  original behavior (not merely a missing string) and passes on the patched
  worktree; any remaining source-text-only fixer is explicitly labeled as a cap.

### ASSUR4-4 — Medium — `PatchSpecialist` proposals are not sandbox-tested

- **Where:** `aegis/remediation.py:472-545`
  (`_review_specialist_proposal`); `aegis/specialists.py:365-410`.
- **Evidence:** The proposal review checks diff shape, file count, line counts,
  dependency violations and secret/redaction rejection, then marks the proposal
  `ACCEPTED_ADVISORY` without applying it to a copy, applying the patch, or
  running the generated/project tests in the sandbox. The deterministic fixer is
  sandbox-tested later; the specialist diff is never tested.
- **Why it matters:** V2-11 acceptance says "`PatchSpecialist` proposals pass every
  constraint, sandbox test, and redaction check." The implementation covers
  constraints and redaction, but sandbox testing is absent. Presenting the
  advisory path without that cap leaves an acceptance check unmet.
- **Required fix:** Apply accepted proposals to an isolated worktree copy and run
  the regression/project tests in the sandbox before returning
  `ACCEPTED_ADVISORY` (still never auto-applying it over deterministic fixers),
  or explicitly record the missing sandbox test as a documented cap and adjust
  docs/roadmap claims. Add a test for a proposal that fails sandbox tests.
- **Acceptance check:** Either a failing proposal is rejected with a sandbox-test
  reason, or the cap is prominently recorded and no doc claims proposals are
  sandbox-tested.

### ASSUR4-5 — Medium — Chaos scenario named `expired_approval_mid_execution` only tests expiry before execution

- **Where:** `scripts/chaos_drill.py:15-17`, `scripts/chaos_drill.py:80`,
  `scripts/chaos_drill.py:583-680`; `docs/DRILLS.md:31`.
- **Evidence:** The scenario creates an approval with `expires_in_seconds=10`,
  advances the clock 11 seconds **before** calling `broker.execute(...)`, and
  checks `pending_approval` with 0 handler calls. The output key is
  `expired_before_execution_blocked` and no execution ever starts while the
  approval is valid and later expires. V2-15's work item and acceptance matrix
  name "expired approval mid-execution"; the docstring itself says "expires
  before execution".
- **Why it matters:** The matrix reports `expired_approval_mid_execution` as pass
  when that condition was never exercised. An approval that is valid at start
  and expires during a long-running action is not covered.
- **Required fix:** Either add a truthful mid-execution test (start an action
  whose handler observes a clock advance/lease loss/approval expiry and verify
  the documented stop behavior) or rename the scenario to
  `expired_approval_before_execution` everywhere and record an explicit cap that
  mid-execution expiry is not implemented/tested in this wave. Keep the matrix
  and docs wording consistent.
- **Acceptance check:** Scenario name, docstring, `docs/DRILLS.md` and what the
  test executes all agree; if named mid-execution, it must exercise expiry after
  execution starts.

### ASSUR4-6 — Medium — Local viewer still puts its token in the URL query string; docs still advertise `?token=`

- **Where:** `aegis/viewer.py:183-185`, `aegis/viewer.py:216`;
  `README.md:168`; `docs/THREAT_MODEL.md:63` (row 15).
- **Evidence:** `start_viewer` returns `http://127.0.0.1:<port>/?token=<token>`
  and the handler reads `parse_qs(parsed.query).get("token")`. The README still
  documents SSE as accepting `?token= for EventSource`, while the control plane
  now rejects `?token=`; threat-model row 15 still says "no MFA; SSE `?token=`
  may appear in access logs; protect `/metrics`", contradicting the new ticket,
  MFA and metrics controls.
- **Why it matters:** V2-13 acceptance says default browser flows never put
  tokens in URL query strings. The default local `aegis view` flow still does,
  and the docs misstate the control-plane auth behavior.
- **Required fix:** Change the local viewer to avoid a query-string token (for
  example set a short-lived HttpOnly SameSite cookie after an authenticated
  bootstrap or use a one-time exchange) and update `tests/test_viewer.py`; update
  `README.md:168` and `docs/THREAT_MODEL.md` row 15 to describe SSE tickets,
  metrics auth and TOTP MFA accurately. If the viewer cannot be changed in this
  wave, record it as an explicit cap and do not claim the acceptance check.
- **Acceptance check:** Viewer URL contains no token and still authenticates;
  docs no longer claim `?token=` SSE works or that MFA/metrics are absent.

### ASSUR4-7 — Medium — SSE ticket and MFA challenge secrets use a time-based fallback

- **Where:** `controlplane/internal/api/tickets.go:33`,
  `controlplane/internal/api/mfa_handlers.go:31`,
  `controlplane/internal/api/handlers.go` `randomID`.
- **Evidence:** Both `issueStreamTicket` and `issueMFAChallenge` build the bearer
  secret as prefix + `randomID("", 24)`. `randomID` falls back to
  `fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())` if `crypto/rand.Read`
  fails. The function also returns a nil error in that case, so issuance
  continues with a predictable credential.
- **Why it matters:** The project rule is fail closed for trust material. A
  degraded RNG must not mint a guessable one-time login challenge or stream
  ticket. The existing `auth.NewSessionToken` path already treats randomness as
  fallible; ticket/challenge issuance should do the same.
- **Required fix:** Generate ticket and MFA challenge secrets directly from
  `crypto/rand` (or an auth helper that returns an error) and return HTTP 500
  without storing a credential when randomness fails. Add a unit test with an
  injected failing reader if the helper is factored.
- **Acceptance check:** A failing RNG causes issuance to fail closed and no
  ticket/challenge is stored or returned.

### ASSUR4-8 — Low — MFA confirm/enroll state update is not atomic for code replay

- **Where:** `controlplane/internal/api/mfa_handlers.go:189-194` (confirm),
  `235-249` (disable).
- **Evidence:** `handleMFAConfirm` calls `VerifyTOTP` using the user's
  `MFALastStep`, then calls non-conditional `SetUserMFA(..., true, step)`.
  Two concurrent confirms can both verify the same code against the stale
  `MFALastStep` and both write enabled state. The login challenge path uses
  atomic `AdvanceUserMFAStep`, but confirm/disable do not fully do so.
- **Why it matters:** Replay protection is advertised for TOTP; enable/disable
  paths have a narrow duplicate-accept race. Impact is limited (no session minted
  on confirm), but the invariant should be uniform.
- **Required fix:** Make the confirm/disable state transition conditional on
  `mfa_last_step < step` (e.g., `AdvanceUserMFAStep` then conditional set, or a
  single conditional UPDATE) and add a concurrent/replay test for confirm.
- **Acceptance check:** Replaying the same code against confirm/disable returns
  a replay error and changes state once.

### ASSUR4-9 — Low — Fuzz target error classification is narrower than documented

- **Where:** `fuzz/run_fuzz.py:62-69` (`_url_scope`), `fuzz/run_fuzz.py:112-120`
  (`_jsonrpc`); `docs/SUPPLY_CHAIN.md` §1.
- **Evidence:** The comment says only documented fail-closed exceptions are
  expected, but `_url_scope` catches `Exception` and unconditionally re-raises;
  `_jsonrpc` catches only `RecursionError`. Anything else raised by parser code
  is recorded as a crash rather than a documented denial.
- **Why it matters:** Future malformed-input error types would be recorded and
  committed as crashes even when the parser failed closed correctly, creating
  noisy false crash records and blocking fuzz CI.
- **Required fix:** Catch the explicit documented error types (scope/policy/MCP
  error classes) as expected denials and re-raise everything else; add a test
  showing a documented error is not recorded as a crash.
- **Acceptance check:** A documented fail-closed parser error yields `ok: true`
  with no crash file; a real unexpected exception still yields a crash record.

### ASSUR4-10 — Low — Scale `duplicate_completions` metric counts extra attempts, not duplicate completions

- **Where:** `scripts/scale_benchmark.py` (`duplicate_completions =
  max(0, total_attempts - intents)`), `docs/BENCHMARKS.md` §3.
- **Evidence:** The metric subtracts intended intents from summed `attempts`.
  Any reclaim/retry without a duplicate completion would be reported as a
  "duplicate completion"; conversely it does not directly count duplicate
  completion writes or duplicate remote objects.
- **Why it matters:** The published "duplicate completions: 0" is true in the
  no-reclaim run, but the metric name overstates what is measured and could
  mislead in reclaim runs.
- **Required fix:** Measure actual duplicate completions (for example attempts
  to complete an already-COMPLETED intent, or duplicate `intent_executions`
  records) or rename the field to `extra_attempts` and keep the reclaim-storm
  duplicate-object check separate.
- **Acceptance check:** Field name matches what is computed; docs describe the
  same measurement.

### ASSUR4-11 — Low — Pre-Wave-4 `proof.harness` evidence is not covered by compatibility tests

- **Where:** `aegis/proof_harnesses.py:303-323`
  (`PROOF_CONTRACT_VERSION_INVALID`), `tests/test_compat_upgrade.py`.
- **Evidence:** The compat suite verifies a v1 signed bundle and v1 finding/run
  state, but not a Wave 3 `proof.harness` evidence payload without the new
  `contract_version`/contract fields. Such stored evidence now fails
  `verify_harness_payload`; the upgrade policy covers bundles and state but does
  not state this harness-evidence tightening as a compatibility decision.
- **Why it matters:** Existing Wave 3 harness evidence cannot be re-verified
  through the current `record_proof()` path after upgrade, and the compatibility
  policy does not record this deliberate change.
- **Required fix:** Either document the deliberate fail-closed tightening and add
  a negative compatibility test/fixture, or add a narrowly versioned verifier
  for legacy harness payloads if re-verification is required.
- **Acceptance check:** Compatibility docs/tests state the treatment of legacy
  harness evidence; the documented behavior matches the verifier.

### ASSUR4-12 — Low — Docs still contain stale statements after Wave 4

- **Where:** `docs/EVALUATION.md:4` ("**No public benchmark result exists yet.**"
  despite §12 publishing a frozen local smoke result); `docs/THREAT_MODEL.md:63`
  row 15 (no MFA / `?token=` / protect `/metrics`); `README.md:168` (SSE
  `?token=`).
- **Evidence:** Section 12 and `releases/benchmarks/README.md` publish the local
  smoke result; the top status line was not updated. Row 15 and README line 168
  contradict the new ticket/MFA/metrics behavior described elsewhere in the same
  files.
- **Why it matters:** Reviewers and operators can read contradictory security
  status and benchmark claims between sections of the same docs.
- **Required fix:** Update the top status lines and stale rows in the final Wave
  4 docs pass; keep the "not a comparative/public benchmark result" boundary
  clear.
- **Acceptance check:** No doc contradicts the implemented SSE ticket, MFA,
  metrics or frozen-local-result behavior; caps remain explicit.

## 3. What was NOT verified

- Full Python suite after the Round 1 review records were added: not re-run by
  this critic. Targeted 146 tests had one failure (ASSUR4-2); the orchestrator's
  earlier run had 1061 tests OK before the review record existed.
- Go: `go test -count=1 ./...` passed locally; `go vet`, `go build`, `-race`,
  live PostgreSQL migration `0004_identity.sql` and PostgreSQL-backed MFA/store
  paths were not re-run here (no PostgreSQL server/`psycopg`).
- Live GitHub draft-PR idempotency against a real test repository: not run
  (loopback/local fake only).
- GitHub Actions workflows (`.github/workflows/ci.yml`, `security.yml`),
  `pip-audit`, `govulncheck`, Trivy image scans, Docker/Compose/kind builds and
  browser E2E: not run here.
- Reference baselines (Decepticon/PentAGI/ARTEX/Strix) and XBOW: not run; no
  comparative result exists (confirmed in `docs/EVALUATION.md` cap).
- Real-host backup/restore, retention apply against production evidence,
  key-rotation drill, TLS termination with nginx and real-host chaos/scale on
  PostgreSQL: not run; only local SQLite/files/git drills were observed.
- Real MFA authenticator device/time-drift behavior and real browser console
  build/typecheck (no `console/node_modules` here): not run.
- Live LLM providers, Neo4j, browser driver and external tool binaries: not run.

## 4. Verdict

**CHANGES REQUIRED**

Blockers: none.
High: ASSUR4-1, ASSUR4-2.
Medium: ASSUR4-3, ASSUR4-4, ASSUR4-5, ASSUR4-6, ASSUR4-7.
Low notes: ASSUR4-8 through ASSUR4-12 (recommended; fix where cheap).
