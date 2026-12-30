# v2 Wave 1 — Product & Provenance Review, Round 3

Date: 2026-12-29. Reviewer: fresh Product & Provenance Critic (did not write the Wave 1
code, fixes, or round 2 benchmark hardening).
Scope: Wave 1 items V2-01 (claim/provenance/pins/capability matrix), V2-02 (evaluation
contract and smoke runner), V2-05 (truncation visibility and exit status) in
`docs/ROADMAP_V2.md`.
Worktree note: changes are uncommitted on `da94e36c`; inspected with `git status
--short`, direct reads of current docs/benchmarks/scripts/tests, and commands below.
`review-a/` and `review-b/` are external source material, not deliverables.

## 1. Ratings

| Area | Score | Reason |
|---|---|---|
| Product claim honesty and positioning | 9/10 | README states plainly that Cerebrus is not production ready, not a drop-in replacement, and not better than all four; default scanner, optional adapters, and roadmap stay separated. |
| Provenance and pin accuracy | 8/10 | All four pins carry one UTC observation timestamp (`2026-12-29T23:17:26Z`) and snapshot semantics; `scripts/check_pin_drift.py` works read-only (ARTEX has drifted again today, expected for a moving branch). |
| Capability matrix evidence quality | 9/10 | All 65 code/test/doc paths cited in the current docs exist except `console/dist`, which is a build output referenced only as an optional env example and test-skip note, not as an existing artifact. All bare `test_*.py` names in the matrix resolve under `tests/`. |
| Docs consistency with Wave 1 behavior | 9/10 | README reports 750 tests and matches a fresh full run; exit code 6, outputs, and `docs/EVALUATION.md` list the same caps/truncation causes and `6 > 2` precedence. |
| Round 2 `case_id` fix documentation | 9/10 | `benchmarks/README.md`, `benchmarks/schema.json`, `docs/EVALUATION.md`, and the round 2 fix record all state the safe single-segment `case_id` rule, containment, existing-directory refusal, and exit 2 with `CASE_FILE_INVALID`. |
| Evaluation contract completeness (V2-02) | 9/10 | Contract, schema, tracks/tracks_requested, proof gate, exit codes, fixture and case-id containment, and limits are complete; no benchmark or XBOW result is claimed. |
| Onboarding and CI clarity | 8/10 | README links `docs/EVALUATION.md`, `docs/ROADMAP_V2.md`, and `docs/EXPERTS_V2.md`; all documented benchmark commands exit 0 locally. CI step not run on GitHub here. |
| Stale wording and link hygiene | 9/10 | No `red-team tool`, `remain UNPINNED`, `review-a/`, `review-b/`, or old ARTEX `300ca2ac` in current docs, CLI help, or benchmarks. |

## 2. Round 2 findings and fix re-check

- SEC-W2-01 (High, `case_id` path escape) — **Fixed and documented.** Schema pattern
  `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` is present in `benchmarks/schema.json:140`;
  `benchmarks/README.md:30` and `docs/EVALUATION.md:185-189` explain the rule,
  containment, and `CASE_FILE_INVALID` exit 2. The round 2 fix record
  (`docs/reviews/v2-wave-1-round-2-fixes.md`) matches the code and tests.
- README test count — **Matches.** Fresh run: `Ran 750 tests in 114.452s`,
  `OK (skipped=9)`, exit 0; `README.md:25` says 750 tests with 9 skipped.
- Benchmark commands — **Pass.** Full, `--tracks blind`, and `--case-file
  benchmarks/cases/local_lab.json` each exit 0 with `validation_errors: []`.
- Stale paths/wording — **Clean** for README, AGENTS.md, THIRD_PARTY_NOTICES.md,
  LICENSE_DECISION.md, EVALUATION.md, ROADMAP_V2.md, EXPERTS_V2.md, PROVENANCE.md,
  UPSTREAM_MAPPING.md, PRODUCT_CHARTER.md, pinned-sources.lock, benchmarks/, and
  `aegis/cli.py`.
- Path check — 65 cited paths checked; only `console/dist` is absent. It is the
  unbuilt console output directory named in README's test-skip note and env example,
  not a claim that the artifact exists.

## 3. Proven findings

None (no Blocker, High, or Medium issue found).

## 4. Optional notes (not required)

- OPT-PROD3-01 — ARTEX moved again during this review (`scripts/check_pin_drift.py`
  exited 1 with drift; Decepticon, PentAGI, and Strix matched). The lock states the
  snapshot rule, so this is expected behavior; re-pin deliberately at release (V2-12).
- OPT-PROD3-02 — README says the test count "includes Wave 1 and fix-round tests";
  add an "as of 2026-12-29" date or refresh at each release so the wording does not
  age.
- OPT-PROD3-03 — `docs/UPSTREAM_MAPPING.md` "Deferred or unverified" still lists a
  benchmark/evaluation corpus without saying a deterministic smoke contract now
  exists (carried from round 2). Not wrong; a short note would avoid ambiguity.
- OPT-PROD3-04 — `tests/test_pin_drift.py` prints comparison tables to stdout during
  test runs (cosmetic, carried from round 2).

## 5. Not verified

- Did not run GitHub Actions, Go control plane tests, console typecheck/test/build,
  PostgreSQL/pgvector tests, Docker/Kubernetes, Playwright, or live LLM/GitHub/Neo4j
  services.
- Did not fetch or read upstream repository contents; checked pin metadata and drift
  script behavior only.
- Did not run an external SARIF 2.1.0 validator.
- Did not independently re-audit the code behind V2-02/V2-05 beyond checking docs and
  running the documented commands (covered by the Security and Assurance critics).

## 6. Commands run

- `python3 -m unittest discover -s tests -t .` → `Ran 750 tests in 114.452s`,
  `OK (skipped=9)`, exit 0.
- `python3 benchmarks/run_benchmark.py --out /tmp/r3-prod-full.json` → exit 0,
  `validation_errors: []`.
- `python3 benchmarks/run_benchmark.py --out /tmp/r3-prod-blind.json --tracks blind`
  → exit 0, `validation_errors: []`.
- `python3 benchmarks/run_benchmark.py --out /tmp/r3-prod-case.json --case-file
  benchmarks/cases/local_lab.json` → exit 0, `validation_errors: []`.
- `python3 scripts/check_pin_drift.py` → exit 1, ARTEX differs from the pinned
  snapshot; others match.
- Python path-existence script over current docs → 65 paths, only `console/dist`
  absent; all bare `test_*.py` names exist.
- Grep for stale terms/paths in current docs → no matches.

## 7. Verdict

VERDICT: NO FURTHER REQUIRED CHANGES
