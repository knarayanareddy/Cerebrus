# v2 Wave 1 — Round 3 Security Architecture Review

Date: 2026-12-29
Scope: Wave 1 items V2-01 (truth/pins/capability matrix), V2-02 (evaluation contract and
local smoke runner), V2-05 (truncation visibility and exit status). Re-review after
`docs/reviews/v2-wave-1-round-2-fixes.md`.
Worktree: commit `da94e36c` plus uncommitted Wave 1, round 1, and round 2 changes
(`git status --short`). Reviewer: fresh Security Architecture Critic; did not write the
Wave 1 code or fixes.

## 1. Prior findings status

| Finding | Status | Evidence |
|---|---|---|
| SEC-W2-01 (High) benchmark `case_id` path escape | **Fixed** | `benchmarks/run_benchmark.py` now has `CASE_ID_RE` (`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`) and `validate_case_id()` called in `load_cases` and `run_cases`. `prepare_case_output_dir()` refuses existing or symlinked case directories and requires the resolved path to stay inside the resolved artifacts root. Repro: an absolute `case_id` (`/tmp/.../outside`) and `../escape` both fail with `CASE_FILE_INVALID` and exit 2; the pre-existing `outside/report.md` kept `PRE-EXISTING`; no files were created in `outside/`; no result JSON was written. |
| SEC-W1-01 (High) depth/symlink skip clean bypass | **Still fixed** | `tests.test_truncation_visibility` passes in the 48-test targeted run; depth, symlink, empty-candidate, and walk-budget tests are present. |
| SEC-W1-02 (Medium) proof gate | **Still fixed** | `proof_gate()` requires present valid bundle, valid signature, and `min_proof_level >= REPRODUCED`; `classify_case` gives `incomplete` otherwise. Negative tests pass. |
| SEC-W1-03 (Medium) fixture `source_root` escape | **Still fixed** | `resolve_fixture_root()` rejects absolute, `..`, and outside-`labs/` paths; `load_cases` validates fixture kind, asset regex, and directory. Escape tests pass. |
| SEC-W1-04 (Low) unsafe `--out` cleanup | **Still fixed** | `main()` creates a fresh `tempfile.mkdtemp(prefix=..., dir=...)`; no `rmtree` of a pre-existing folder. |
| SEC-W1-05 (Low) pin drift | **Still fixed as a snapshot rule** | `scripts/check_pin_drift.py` returned `ARTEX: DRIFT` (live `532bf703…` vs pin `8afbb505…`) and exit 1 without rewriting the lock. Decepticon, PentAGI, and Strix matched. This is the documented snapshot behavior, not a defect. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Governance, positioning, provenance | 8/10 | README, charter, and matrix separate scanner, adapters, and roadmap; pins are timestamped; drift script works read-only. |
| Fail-closed truncation and clean-result guarantee | 8/10 | Depth, symlink, walk-budget, and cap skips set incomplete and exit 6; coverage cannot be `covered` when scope is skipped. |
| Evidence and benchmark result integrity | 8/10 | Proof gate is enforced in classification and exit status; invalid, missing, or weak proof cannot pass or count as a clean negative. |
| Authorized-use boundary and path containment in benchmark tooling | 8/10 | Fixture roots must resolve under `labs/`; `case_id` is one safe segment; case directories are fresh and contained; unsafe case files exit 2 before any scan. |
| Secrets and result data handling | 7/10 | Result JSON records rule IDs, statuses, paths, and hints only; no secret or key material found in the smoke result. |
| CI workflow safety | 8/10 | One loopback smoke step in the existing `python` job; permissions and pinned actions unchanged. |
| Test quality for the new behavior | 8/10 | 48 targeted tests pass (benchmark 29, truncation, pin drift); new tests cover the `case_id` attacks and existing-directory/symlink refusal. |

## 3. Findings

No Blocker, High, or Medium findings in this round.

Optional notes (not required to close Wave 1):
- SEC-W3-N1 (Low, optional) — If a caller invokes `run_cases()` directly with a spec
  that did not pass through `load_cases()`, case IDs are validated per case, so an
  earlier valid case can run before a later invalid ID fails. `main()` validates all
  cases first, so the CLI path fails closed before any scan. Add an upfront
  `validate_case_id` loop in `run_cases()` in a later cleanup.
- SEC-W3-N2 (Low, optional) — Case-file `hints` strings are copied to result JSON
  without a length cap or redaction. Operator-supplied case files only. Bound length
  and redact in a later cleanup.
- SEC-W3-N3 (Low, optional) — `aegis/agents.py:_record_accounting` still swallows
  write exceptions; coverage still fails closed through the runner's own incomplete
  reason. A fault-injection test would harden it.
- SEC-W3-N4 (Observation, not a defect) — ARTEX's default branch moved again during
  this review. The lock records a snapshot with a UTC timestamp, and the drift script
  reports the difference without rewriting. Re-pin at release.

## 4. Not verified

- Did not run the full 750-test Python suite in this round; the orchestrator reported
  `Ran 750 tests, OK (skipped=9)` and the fix record matches. I ran the 48 targeted
  tests (`tests.test_benchmark_schema`, `tests.test_truncation_visibility`,
  `tests.test_pin_drift`) — all OK.
- Did not run GitHub Actions, PostgreSQL, Go, console, Docker, Kubernetes, browser
  driver, or live LLM/GitHub/Neo4j services (none are part of Wave 1).
- Did not independently audit unchanged v1.0 code beyond its interaction with Wave 1.
- Did not fetch or review upstream repository contents; checked only pin SHAs and
  drift output.

## 5. Verdict

VERDICT: NO FURTHER REQUIRED CHANGES
