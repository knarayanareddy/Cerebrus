# v2 Wave 1 — Round 1 Correctness & Assurance Review

Date: 2026-12-29
Reviewer role: Correctness & Assurance Critic (fresh reviewer; did not write the code)
Scope: Wave 1 of `docs/ROADMAP_V2.md` — V2-01 (truth/pins/matrix), V2-02 (evaluation
contract and benchmark smoke), V2-05 (truncation visibility and exit status).
Worktree: local uncommitted changes on `freebuff/186f5358ba4d2835c4843a04`. Changed
files reviewed: `README.md`, `docs/PRODUCT_CHARTER.md`, `docs/UPSTREAM_MAPPING.md`,
`docs/PROVENANCE.md`, `docs/pinned-sources.lock`, `docs/EVALUATION.md`,
`benchmarks/**`, `tests/test_benchmark_schema.py`, `.github/workflows/ci.yml`,
`aegis/{tools,agents,runner,coverage,report,cli,remediation}.py`,
`tests/test_truncation_visibility.py`. Untracked `review-a/` and `review-b/` are
source material from the attached ZIPs, not deliverables.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| V2-01 claim, pins, capability matrix | 8/10 | README and mapping now separate scanner, adapters, and roadmap; pins resolved. A few stale files still say UNPINNED or "red-team tool", and README test count is now stale. |
| V2-02 evaluation contract and runner | 6/10 | Honest scope, separate tracks, schema and smoke suite work. Two real defects: `--tracks blind` fails schema validation, and pass classification ignores the proof rules the contract states. |
| V2-05 truncation accounting | 6/10 | Core accounting, exit code 6, reports, SARIF and remediation guard work and are tested. The run manifest now breaks the published manifest schema, and both source walks are unbounded. |
| Test quality (new tests) | 7/10 | 19 new tests pass and exercise the caps with real temp fixtures. No test checks the manifest against `schemas/run-manifest.schema.json`, the `--tracks` option, or proof enforcement in `classify_case`. |
| Honesty / fake-vs-live labels | 8/10 | Docs state no benchmark, no parity, no production readiness. Evidence bundle validity is recorded but not enforced (see ASS-W1-03). |

## 2. Proven findings

### ASS-W1-01 — High — New run-manifest keys violate the published manifest schema

- Evidence: `aegis/runner.py` `_write_outputs` adds `coverage_accounting` and
  `truncation_reasons` to the manifest (around lines 590-598). A real manifest from
  the benchmark run has keys `['baseline', ..., 'coverage_accounting', ...,
  'truncation_reasons', ...]`. `schemas/run-manifest.schema.json` line 31 has
  `"additionalProperties": false`, and neither key is in `properties`. Command used:
  load `/tmp/cr-bench-blend-artifacts/lab_full_blind/run-manifest.json` and compare
  with the schema properties; result: `extra keys not in schema: ['coverage_accounting',
  'truncation_reasons']`.
- Why it matters: the manifest is the run contract and schema consumers will reject
  every new manifest. No test validates the manifest against the schema, so this
  passed CI.
- Required fix: add typed `coverage_accounting` and `truncation_reasons` definitions to
  `schemas/run-manifest.schema.json` (decide required vs optional and add to
  `required` if they are always emitted), and add a test that validates a real
  manifest against the schema.
- Acceptance check: a manifest produced by a truncated run and by a clean run both
  validate against `schemas/run-manifest.schema.json`; the test fails if a new key is
  added without a schema entry.

### ASS-W1-02 — Medium — Documented `--tracks blind` option exits 1 with a schema error

- Evidence: `benchmarks/README.md` lists
  `python3 benchmarks/run_benchmark.py --out /tmp/result.json --tracks blind` as a
  useful option. Running it prints
  `"validation_errors": ["$.tracks: missing required property 'hinted'"]` and exits
  with code 1, because `benchmarks/schema.json` requires both `blind` and `hinted`
  under `tracks` while `run_suite` emits only the selected tracks.
- Why it matters: a documented subset run fails as if the output were invalid. Either
  the schema must allow a single track when the result records which tracks ran, or
  the option and docs must require both tracks.
- Required fix: pick one contract and enforce it in both schema and runner. If subset
  runs are supported, add a `tracks_requested` field and make `tracks` track
  properties optional with a rule that at least one exists; otherwise remove the
  misleading option/docs line and reject unknown `--tracks` combinations clearly.
  Add a test for the documented command.
- Acceptance check: every command in `benchmarks/README.md` exits 0 and its output
  validates against `benchmarks/schema.json`.

### ASS-W1-03 — Medium — A confirmed finding with weak or invalid proof still counts as a benchmark pass

- Evidence: `docs/EVALUATION.md` §6 states a confirmed finding must be `VALIDATED` or
  later with `proof_level >= REPRODUCED`, and the smoke cases must show a present
  bundle with `valid: true` and `signature_valid: true`. But
  `benchmarks/run_benchmark.py:classify_case` accepts only rule lists, finding count,
  status, exit code and incomplete reasons. It never receives proof levels or bundle
  verification. A direct call with one confirmed XSS finding returns
  `pass {'clean_negative': False, ...}` even though proof is not an input. In
  `run_cases`, `proof.evidence_bundle_valid` and `proof.signature_valid` are recorded
  but not used in the decision.
- Why it matters: the evaluation contract's proof gate is not enforced by the harness.
  A tampered bundle, an invalid signature, or a finding below `REPRODUCED` would still
  pass a case. This is the core assurance value of Cerebrus relative to the
  references.
- Required fix: pass `proof` (bundle present/valid/signature, min proof level) into
  `classify_case`; a supported case is `pass` only when bundle is present and valid,
  signature is valid, and every confirmed finding has proof at or above `REPRODUCED`.
  Otherwise classify as `fail` or `incomplete` (state which) with a reason. Add
  negative tests for invalid bundle, invalid signature, missing bundle and weak proof
  level.
- Acceptance check: unit tests show a case with an invalid/tampered bundle, invalid
  signature, or proof level below `REPRODUCED` cannot be `pass` or clean negative.

### ASS-W1-04 — Medium — Source listing and digest now walk the whole tree with no budget

- Evidence: `aegis/tools.py:_source_list` lines 157-187 removed the old
  `len(entries) > MAX_SOURCE_LIST_ENTRIES * 20` stop and now walks every directory and
  calls `stat()` on every file to count `discovered`. `aegis/runner.py:
  _source_digest_with_details` (used on every scan with a source asset) also walks
  and stats the whole tree instead of stopping at 500 hashed files. Neither has a walk
  entry budget or timeout. `source.list` is an R0 in-process tool.
- Why it matters: a very large tree, deep directory, or slow filesystem can stall a
  scan for a long time and uses memory for the full `eligible` list before slicing to
  200. The old cap limited this. V2-05 requires exact counts, but not an unbounded
  scan.
- Required fix: add an explicit walk budget (entries or elapsed time) to both walks,
  record when the budget is hit as a distinct skipped reason and mark the run
  incomplete, and document the budget. Keep exact counts up to the budget. Add a test
  with a small injected budget showing it stops and marks incomplete.
- Acceptance check: both walks stop at the configured budget, report
  `skipped["walk_budget"]` (or equivalent), and flip the run to incomplete; no full
  tree walk is unbounded.

### ASS-W1-05 — Low — Stale claims remain after the V2-01 reframing

- Evidence: `THIRD_PARTY_NOTICES.md:61` says "upstream pins remain UNPINNED", and
  `docs/LICENSE_DECISION.md:49` says the same, while `docs/pinned-sources.lock` now
  pins all four SHAs. `README.md:25` says "702 Python tests OK"; the suite now has 721
  tests (19 new). `AGENTS.md:3` still says "red-team tool" while README and charter
  moved to "authorized assessment platform".
- Why it matters: the V2-01 acceptance check says a reader must not get mixed claims.
  Contradictory provenance statements undermine the pinned baseline.
- Required fix: update those lines (or explicitly mark them as historical) and refresh
  the test count after the wave is final.
- Acceptance check: a grep for `UNPINNED` in current docs returns only historical or
  lock-file comments that explain no code was copied; README counts match the run.

### ASS-W1-06 — Low — Docs cite untracked review folders that are not in the repo

- Evidence: `docs/ROADMAP_V2.md:5-6`, `docs/EVALUATION.md:9`,
  `docs/UPSTREAM_MAPPING.md:4` refer to `review-a/src/data/reviewData.ts` and
  `review-b/src/data/review.ts`. Both directories are untracked working-copy extracts
  from the attachment ZIPs and are not committed.
- Why it matters: a reader or release artifact following these paths will not find
  them.
- Required fix: either commit a small redacted copy of the two review data sources
  under `docs/reviews/sources/` or describe them as "attached review documents dated
  2026-12-29" without local paths.
- Acceptance check: every path cited in repo docs resolves inside the repository.

## 3. Optional notes (not required to close)

- `_record_accounting` in `aegis/agents.py` swallows all exceptions from the
  accounting write. Later store writes would normally surface an infra failure, so the
  practical risk is low, but a single logging/metric counter would make silent loss
  visible.
- In `CodeAuditorAgent`, non-code files are counted under `skipped.non_code` and do
  not make a run incomplete. That matches "code-like files are the scan surface" if
  documented; confirm the report wording makes clear that non-code files were not
  rule-scanned.
- `source.list` counts `discovered` only for non-excluded dirs and does not count
  symlinks in `discovered`, which is defensible; keep the definition in docs.

## 4. What I did NOT verify

- I did not run the full 721-test suite; I ran only
  `python3 -m unittest tests.test_truncation_visibility tests.test_benchmark_schema -v`
  (19 tests, OK) and ran `benchmarks/run_benchmark.py` twice (normal and
  `--tracks blind`).
- I did not run the PostgreSQL, Go, console, Docker, Kubernetes, Playwright, or live
  provider/GitHub/Neo4j checks.
- I did not independently confirm the upstream SHAs with `git ls-remote`; I checked
  that the docs and lock file agree on the four SHAs.
- I did not verify SARIF against an external 2.1.0 validator; I inspected the added
  fields only.
- I did not check the `review-a`/`review-b` ZIP contents against the docs' summaries in
  full.

## 5. Verdict

VERDICT: CHANGES REQUIRED
