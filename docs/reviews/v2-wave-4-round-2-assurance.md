# Cerebrus — AEGIS v2 Wave 4 — Correctness & Assurance Critic — Round 2

Date: 2026-12-30
Scope: V2-11, V2-12, V2-13, V2-14, V2-15 at commits `3872c3b` and `800341e`
(clean frozen result) on branch `freebuff/multi-agent-ai-penetration-testing-tool`.
Reviewer: fresh Correctness & Assurance Critic (did not implement or fix this wave).

## Commands run

- Inspected the Round 1 assurance findings (`docs/reviews/v2-wave-4-round-1-assurance.md`),
  the Round 1 fixes record (`docs/reviews/v2-wave-4-round-1-fixes.md`), the Wave 4
  contract (`docs/ARCHITECTURE_V4.md`), `AGENTS.md`, and the changed code/tests.
- `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .` →
  `Ran 1079 tests`, `OK (skipped=32)`, exit 0.
- `cd controlplane && go test -count=1 ./... && go vet ./... && go build ./... && go test -race -count=1 ./...`
  → all packages pass, exit 0.
- `/opt/homebrew/bin/python3.13 benchmarks/run_benchmark.py --out /tmp/assur-r2-bench.json`
  → exit 0, `validation_errors: []`.
- `/opt/homebrew/bin/python3.13 benchmarks/publish_result.py --check releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json`
  → exit 0 (`valid: true`, commit `3872c3bb44269e07f0006b99e4bfe01f73ad271d`, dirty false).
- `/opt/homebrew/bin/python3.13 scripts/chaos_drill.py` → exit 0 (7/7).
- `/opt/homebrew/bin/python3.13 scripts/scale_benchmark.py` → exit 0.
- `/opt/homebrew/bin/python3.13 fuzz/run_fuzz.py --seconds 0.2 --max-cases 200` →
  exit 0, `cases_run: 200`, `mutations_run: 97`, `crashes: []`, `ok: true`.
- `/opt/homebrew/bin/python3.13 scripts/scan_secrets.py` → exit 0, 0 findings.
- `/opt/homebrew/bin/python3.13 scripts/check_exceptions.py` → exit 0, active 2.
- Read the Round 2 security/product records only after forming the findings above;
  the product record independently flags stale README status/result text, which
  this critic does not duplicate except where it affects assurance checks.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Retention fail-closed planning | 9/10 | Corrupt/symlinked metadata now blocks the whole engagement, emits no candidates for it, and `--apply` refuses; regression tests pass. |
| Proof contract / plugin binding | 8/10 | Rule/class binding and sandbox checks are tested; legacy harness compatibility treatment (ASSUR4-11) is still undocumented/uncovered. |
| Behavioral regression + specialist advisory | 8/10 | All four supported fixers generate runtime checks that fail on original and pass patched; specialist advisories are applied to an isolated copy and sandbox-tested with rejection tests. |
| Benchmark publisher / frozen result | 9/10 | Clean-tree provenance, schema/checksum checks and dirty/mismatch refusal are implemented and tested; published `v2.0.0-rc.1` check passes. |
| SSE tickets / MFA / viewer | 8/10 | Tickets/MFA fail closed on RNG failure, viewer uses POST login + HttpOnly cookie and no URL token, caps enforced; confirm/disable replay test gap remains (ASSUR4R2-3). |
| Fuzz / compatibility / scale / chaos | 6/10 | Fuzz/chaos/scale scripts pass and metrics are honestly named; documented fuzz-error classification (ASSUR4-9) is still not implemented and the fix record overstates it. |
| Round 1 fixes record accuracy | 5/10 | Three Low/Medium items are recorded as fixed without the required code/test/doc change; see ASSUR4R2-1..3. |

## 2. Findings

### ASSUR4R2-1 — Medium — Round 1 ASSUR4-11 is still unfixed and the fixes record overstates it

- **Where:** `aegis/proof_harnesses.py:334-335` (`PROOF_CONTRACT_VERSION_INVALID`),
  `docs/SUPPLY_CHAIN.md` §4 upgrade policy, `tests/test_compat_upgrade.py`,
  `tests/fixtures_compat/`, `docs/reviews/v2-wave-4-round-1-fixes.md:68-69`.
- **Evidence:** `verify_harness_payload` rejects any payload whose
  `contract_version` is not `aegis-proof-v1`. There is no fixture or test for a
  pre-Wave-4/Wave-3 `proof.harness` payload lacking the new contract fields, and
  `docs/SUPPLY_CHAIN.md` §4 lists only the v1 signed bundle and v1 finding/run
  state. The Round 1 fixes record says "Compatibility fixtures/tests cover
  pre-Wave-4 proof.harness evidence", which is not true in the tree.
- **Why it matters:** Round 1 ASSUR4-11 required either a narrow versioned verifier
  or an explicit documented fail-closed tightening plus a negative compatibility
  test/fixture. Existing Wave 3 harness evidence silently becomes non-verifiable
  under the current `record_proof()` path with no upgrade-policy statement, and
  the review record claims coverage that does not exist.
- **Required fix:** Add a frozen legacy harness fixture (or inline negative test)
  that asserts a payload without `contract_version` returns
  `PROOF_CONTRACT_VERSION_INVALID`, and document the deliberate fail-closed
  tightening in `docs/SUPPLY_CHAIN.md` §4 and `tests/fixtures_compat/README.md`.
  Alternatively implement a narrowly versioned verifier if legacy re-verification
  is intended. Correct the Round 1 fixes record to match.
- **Acceptance check:** A test covers the legacy payload behavior, the policy
  explicitly states it, the verifier behavior matches the policy, and the fixes
  record no longer claims absent fixtures/tests.

### ASSUR4R2-2 — Medium — Round 1 ASSUR4-9 fuzz error classification is still unfixed and the fixes record overstates it

- **Where:** `fuzz/run_fuzz.py:55-63` (`_url_scope`), `fuzz/run_fuzz.py:104-110`
  (`_jsonrpc`), `fuzz/run_fuzz.py:378-390` (`execute`),
  `docs/SUPPLY_CHAIN.md:24-27`, `tests/test_fuzz.py`,
  `docs/reviews/v2-wave-4-round-1-fixes.md:64-65`.
- **Evidence:** `_url_scope` wraps malformed pattern checks in
  `except Exception: raise` (it re-raises every exception), `_jsonrpc` catches only
  `RecursionError`, and `execute` saves a crash record for every `Exception`.
  `docs/SUPPLY_CHAIN.md` still states that a target failing closed by raising a
  documented error is treated as expected and only unhandled exceptions are
  crashes. No test verifies a documented fail-closed parser error yields
  `ok: true` with no crash file. The Round 1 fixes record says fuzz
  classification and docs agree, which is not true.
- **Why it matters:** Round 1 ASSUR4-9 required explicit documented error types
  to be accepted as expected denials with a test, or the documentation/claim to
  be narrowed. As written, a future documented parser denial is still committed
  as a crash and blocks fuzz CI, contradicting the policy and the fix record.
- **Required fix:** Either (a) classify the explicit documented fail-closed error
  types (scope/policy validation `ValueError`/documented scope errors; MCP
  `MCPError` where raised) as expected denials in the targets or `execute`,
  re-raising anything else, and add a test where a documented denial returns
  `ok: true` with no crash file while an unexpected `RuntimeError` still writes
  a crash record; or (b) if all exceptions are intentionally crashes, remove the
  "documented error expected" sentence from `docs/SUPPLY_CHAIN.md` and correct
  the Round 1 fixes record to state the cap instead of claiming agreement.
- **Acceptance check:** Policy wording, implementation, tests, and Round 1 fixes
  record agree on the classification; if option (a), the documented-error test
  and unexpected-error test both exist.

### ASSUR4R2-3 — Low — ASSUR4-8 confirm/disable replay coverage is missing and sequential replay returns a different error

- **Where:** `controlplane/internal/api/mfa_handlers.go:237-270` (confirm),
  `controlplane/internal/api/mfa_handlers.go:300-335` (disable),
  `controlplane/internal/api/identity_test.go`,
  `controlplane/internal/api/hardening_test.go`,
  `docs/reviews/v2-wave-4-round-1-fixes.md:60-61`.
- **Evidence:** The atomic `AdvanceUserMFAStep` guard was added before
  `SetUserMFA`, which addresses the race. However no Go test confirms a replayed
  TOTP code against `/mfa/confirm` or `DELETE /mfa` returns a replay error and
  changes state once; the existing tests perform one confirm/disable. A sequential
  replay after success hits the earlier `MFA_ALREADY_ENABLED` /
  `MFA_NOT_ENABLED` checks (409), not `MFA_CODE_REPLAYED` (401), whereas the
  Round 1 acceptance asked for a replay error.
- **Why it matters:** The atomic code path is present but the acceptance test is
  absent, and the fixes record marks the finding fixed without verifying replay.
- **Required fix:** Add a Go test that replays the same confirm code (and disable
  code) and verifies state changes once; either document/accept the later
  409 `MFA_ALREADY_ENABLED`/`MFA_NOT_ENABLED` response for sequential replay or
  order the checks to return `MFA_CODE_REPLAYED` if that error is required. Update
  the fixes record wording.
- **Acceptance check:** A test covers replay on confirm/disable, the returned
  error/state behavior matches the documented expectation, and the fixes record
  is accurate.

## 3. Round 1 findings verified fixed

- **ASSUR4-1:** `retention_plan` blocks an engagement on corrupt/symlinked/invalid
  metadata and emits no candidates for it; `retention_job.py --apply` refuses
  blocked plans. Tests cover corrupt shared-blob and symlinked metadata.
- **ASSUR4-2:** Secret scan now reports 0 findings on the tree; the full Python
  suite passes; the PEM-marker regression is closed without weakening detection
  (real key fixtures still fail).
- **ASSUR4-3:** All four supported fixers (XSS, secret, debug, TLS) generate
  `test_behavioral_fix` runtime checks; `tests/test_behavioral_regression.py`
  proves fail-on-original and pass-after-patch for XSS plus generated coverage for
  secret/debug/TLS. No source-text-only supported fixer remains.
- **ASSUR4-4:** `PatchSpecialist` advisories are applied only to an isolated
  worktree copy and sandbox-tested (`network=none`, read-only), with rejection
  tests for compile failure, secret leak, extra files, bad diff and missing
  worktree.
- **ASSUR4-5:** `expired_approval_mid_execution` now advances the clock inside the
  in-flight handler, records `expired_during_handler: true`, exactly one side
  effect, and blocks replay/new actions after expiry. Docs and results agree.
- **ASSUR4-6:** Local viewer uses a POST login form and HttpOnly SameSite=Strict
  session cookie; `start_viewer` URL contains no token; README and THREAT_MODEL
  row 15 describe tickets/MFA/metrics correctly.
- **ASSUR4-7:** `randomID` returns an error on RNG failure; ticket and MFA
  challenge issuance fail closed without storing credentials; Go test injects a
  failing reader and checks 500/no stored state.
- **ASSUR4-10:** `duplicate_completions` was renamed to `extra_attempts` in the
  scale output and docs, with the reclaim duplicate-object check kept separate;
  tests assert the field is absent.
- **ASSUR4-12:** EVALUATION top status, THREAT_MODEL row 15 and README SSE text
  were updated; remaining README status/result pointer issues are tracked by the
  product critic.

## 4. What was NOT verified

- Docker/Compose/kind, live PostgreSQL/pgvector migration `0004_identity.sql`,
  PostgreSQL-backed MFA/store paths and multi-worker scale (no server/Docker).
- Live GitHub draft-PR idempotency, GitHub Actions/CI workflows, dependency/image
  scanners, real Chromium/Playwright, live providers/browser/tool binaries.
- Real-host TLS/nginx, backup/restore/retention apply on production evidence,
  key-rotation drill, and real remote rollback.
- Reference baselines (Decepticon/PentAGI/ARTEX/Strix) and XBOW were not run; no
  comparative score exists. The published result is a deterministic local smoke
  result only.
- Native `cryptography` parity and real authenticator device/time-drift tests.

## 5. Verdict

**CHANGES REQUIRED**

Most Round 1 fixes are verified with tests, but ASSUR4-9 and ASSUR4-11 remain
unfixed while the Round 1 fixes record claims they are fixed, and ASSUR4-8 lacks
the acceptance replay test. These are bounded fixes; re-run the assurance checks
after they are applied.
