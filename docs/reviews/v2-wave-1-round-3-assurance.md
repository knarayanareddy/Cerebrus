# v2 Wave 1 — Round 3 Correctness & Assurance Review

Date: 2026-12-29
Reviewer role: fresh Correctness & Assurance Critic (did not write the Wave 1 code,
fixes, or round 2 benchmark hardening)
Scope: Wave 1 of `docs/ROADMAP_V2.md` — V2-01 (truth/pins/matrix), V2-02 (evaluation
contract and benchmark smoke), V2-05 (truncation visibility and exit status).
Worktree: commit `da94e36c` plus uncommitted Wave 1, round 1, and round 2 changes on
`freebuff/186f5358ba4d2835c4843a04`. Reviewed against
`docs/reviews/v2-wave-1-round-2-security.md`,
`docs/reviews/v2-wave-1-round-2-fixes.md`,
`docs/reviews/v2-wave-1-round-2-assurance.md`, and the current worktree. Untracked
`review-a/` and `review-b/` are external review source extracts, not deliverables.

## 1. Prior findings status

| Finding | Status | Evidence |
|---|---|---|
| SEC-W2-01 (High): benchmark `case_id` path escape | **Fixed** | `benchmarks/run_benchmark.py:369` `validate_case_id()` uses `CASE_ID_RE = ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`. It is called in `load_cases` (line 429), `run_cases` (line 526), and `prepare_case_output_dir()` (line 380). `prepare_case_output_dir()` refuses an existing or symlinked case directory and checks the resolved path with `relative_to(base)` inside the resolved artifacts root. The 29 benchmark tests include absolute, `..`, `a/b`, backslash, empty, whitespace, NUL, over-length IDs, pre-existing `report.md` untouched, existing-directory refusal, and symlink refusal. |
| ASS-W1-01 (High): manifest schema broke on new keys | **Still fixed** | `schemas/run-manifest.schema.json` includes typed `coverage_accounting` and `truncation_reasons`. `tests/test_truncation_visibility.py` validates real clean and truncated manifests against the schema; targeted tests pass. |
| ASS-W1-02 (Medium): `--tracks blind` exited 1 | **Still fixed** | Ran `python3 benchmarks/run_benchmark.py --out /tmp/r3-ass-blind.json --tracks blind` → exit 0, `validation_errors: []`. Subset schema tests pass. |
| ASS-W1-03 (Medium): weak or invalid proof counted as pass | **Still fixed** | `proof_gate()` and `classify_case()` require a present valid bundle, valid signature, and `min_proof_level >= REPRODUCED`; otherwise the outcome is `incomplete` with `proof_*` reasons. Smoke run shows `incomplete: 0`, `validation_errors: []`, passed 2 blind / 1 hinted. Negative proof tests pass. |
| ASS-W1-04 (Medium): unbounded source walks | **Still fixed** | Walk budgets and `walk_budget` accounting tests pass. |
| ASS-W1-05 / ASS-W1-06 (Low): stale claim and untracked review paths | **Still fixed** | `README.md:25` reports 750 Python tests and matches a fresh full run. `README.md` count and `docs/EVALUATION.md` caps/exit precedence remain consistent with the code and tests. |
| PROD-W1-01 / SEC-W1-05 pin snapshot | **Still fixed as a snapshot rule** | Pins carry one UTC observation timestamp; the drift script reports movement and never rewrites the lock. ARTEX moved again during the day; this is expected snapshot behavior, not a Wave 1 defect. |
| SEC-W1-01 depth/symlink truncation | **Still fixed** | `CapBypassRegressionTests` and the truncation suite pass in the targeted run. |
| SEC-W1-03 fixture `source_root` containment | **Still fixed** | Escape tests pass; `resolve_fixture_root()` and `load_cases` containment checks are in place. |
| SEC-W1-04 artifacts cleanup | **Still fixed** | Artifacts use `tempfile.mkdtemp`; cleanup does not remove a pre-existing directory. Pre-existing-directory test passes. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| V2-01 claims, pins, capability matrix | 9/10 | Honest layering, timestamped snapshot pins, read-only drift check; docs remain consistent with the run. |
| V2-02 evaluation contract and benchmark runner | 9/10 | Proof gate, fixture containment, `case_id` containment, fresh case directories, and subset tracks all work and are tested. |
| V2-05 truncation accounting | 9/10 | Caps, depth/symlink skips, and walk budgets set incomplete and exit 6 through manifest, reports, and SARIF. |
| Round 2 fix correctness and regression risk | 9/10 | The `case_id` fix fails closed before scan, refuses existing directories, and does not change the normal benchmark output or schema. |
| Test quality | 9/10 | 48 targeted tests pass (29 benchmark, truncation, pin drift); full suite 750 tests pass with 9 skips. |
| Honesty and fake-vs-live labels | 9/10 | No public benchmark, parity, or production-ready claim; unverified items stay labeled. |

## 3. Findings

No Blocker, High, or Medium findings in this round. Round 1 assurance findings and
the round 2 security fix hold with no detected regression.

Optional notes (not required to close Wave 1):
- ASS-W3-N1 (Low, optional) — `run_cases()` validates `case_id` per case as it
  iterates. `main()` validates all cases first, so the CLI path fails closed before
  any scan. A direct caller of `run_cases()` with an unvalidated spec could run an
  earlier valid case before a later invalid ID fails. Add an upfront validation loop
  in a later cleanup.
- ASS-W3-N2 (Low, optional) — Benchmark `hints` strings are copied to result JSON
  without a length cap or redaction. Operator-supplied case files only.
- ASS-W3-N3 (Low, optional) — `aegis/agents.py:_record_accounting` still swallows
  accounting write exceptions. Coverage still fails closed through the other path.
- ASS-W3-N4 (Observation, not a defect) — ARTEX's default branch moved again during
  review. The lock records a timestamped snapshot and the drift script reports the
  difference without rewriting. Re-pin deliberately at release (V2-12).
- ASS-W3-N5 (Low, optional) — `tests/test_pin_drift.py` lets diagnostic tables print
  during test runs (cosmetic log noise).

## 4. What I did NOT verify

- PostgreSQL tests, Go control plane tests (including race), console
  typecheck/tests/build, Docker, Kubernetes, Playwright, and live LLM/GitHub/Neo4j
  services.
- The GitHub Actions workflow was not run; only the local benchmark smoke step was
  run.
- SARIF output was not checked with an external SARIF 2.1.0 validator.
- Upstream commit contents were not reviewed; only pin/drift metadata was checked.
- No end-to-end tampered-bundle benchmark subprocess test was added; negative proof
  cases are unit-level plus the real smoke run.

## 5. Commands run

- `python3 -m unittest tests.test_benchmark_schema tests.test_truncation_visibility tests.test_pin_drift`
  → `Ran 48 tests in 10.610s`, `OK`, exit 0.
- `python3 -m unittest discover -s tests -t .` → `Ran 750 tests in 106.055s`,
  `OK (skipped=9)`, exit 0.
- `python3 benchmarks/run_benchmark.py --out /tmp/r3-ass-full.json` → exit 0,
  `validation_errors: []`, blind passed 2 / incomplete 0, hinted passed 1 /
  incomplete 0.
- `python3 benchmarks/run_benchmark.py --out /tmp/r3-ass-blind.json --tracks blind`
  → exit 0, `validation_errors: []`.
- `grep` inspection of `validate_case_id` call sites, `prepare_case_output_dir`, and
  `README.md:25` test count.

## 6. Verdict

VERDICT: NO FURTHER REQUIRED CHANGES
