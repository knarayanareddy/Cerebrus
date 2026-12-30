# v2 Wave 1 — Round 2 Correctness & Assurance Review

Date: 2026-12-29
Reviewer role: fresh Correctness & Assurance Critic (did not write the Wave 1 code or
the round 1 fixes)
Scope: Wave 1 of `docs/ROADMAP_V2.md` — V2-01 (truth/pins/matrix), V2-02 (evaluation
contract and benchmark smoke), V2-05 (truncation visibility and exit status).
Worktree: commit `da94e36c` plus uncommitted Wave 1 and round 1 fix changes on
`freebuff/186f5358ba4d2835c4843a04`. Reviewed against
`docs/reviews/v2-wave-1-round-1-assurance.md` and
`docs/reviews/v2-wave-1-round-1-fixes.md`. Untracked `review-a/` and `review-b/` are
external review source extracts, not deliverables.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| V2-01 claims, pins and capability matrix | 9/10 | README separates scanner, adapters and roadmap; matrix paths exist; stale wording removed; pins are timestamped snapshots with a live drift check (ARTEX drifted again during review; ledger states this honestly). |
| V2-02 evaluation contract and benchmark runner | 9/10 | Contract, schema, separation of tracks and outcomes, proof gate, fixture containment, subset runs and safe artifact directory all work and are tested. |
| V2-05 truncation accounting | 9/10 | Depth, symlink, walk-budget, list, agent and digest caps now mark incomplete and propagate to manifest, JSON, Markdown, SARIF and exit code 6. |
| Test quality (Round 1 fixes) | 9/10 | 42 new tests pass (14 truncation, 23 benchmark, 6 pin-drift incl. unittest module adds 42 total); full suite passes. Some pin-drift tests print tables to stdout (cosmetic). |
| Honesty and fake-vs-live labels | 9/10 | No public benchmark, parity or production-ready claim; unverified items stay labeled. |

## 2. Verification of round 1 required findings

| Finding | Status | Evidence |
|---|---|---|
| ASS-W1-01 (High): manifest schema broke on new keys | Fixed | `schemas/run-manifest.schema.json` types and requires `coverage_accounting` and `truncation_reasons`; `tests/test_truncation_visibility.py:ManifestSchemaTests` validates real clean and truncated manifests, both pass. |
| ASS-W1-02 (Medium): `--tracks blind` exited 1 with schema error | Fixed | `benchmarks/run_benchmark.py --out /tmp/r2-ass-blind.json --tracks blind` exited 0, `validation_errors: []`, `tracks` contains only `blind`, `tracks_requested: ["blind"]`. `tests/test_benchmark_schema.py:BenchmarkTrackSubsetTests` covers both documented commands. |
| ASS-W1-03 (Medium): confirmed finding with weak or invalid proof counted as a pass | Fixed | `proof_gate()` now requires bundle present, bundle valid, signature valid, and every confirmed finding `proof_level >= REPRODUCED`. Missing bundle, invalid bundle, invalid signature, missing level, `OBSERVED` and `CORROBORATED` all give `outcome: incomplete` with `proof_*` reasons; never `pass` or a clean negative. Rule failures stay `fail`. Unit tests cover each case; `result_exit_code` returns 1 for `fail`/`incomplete`/`error`; the smoke run shows valid bundles, valid signatures and `REPRODUCED` for all supported cases. |
| ASS-W1-04 (Medium): unbounded source listing and digest walks | Fixed | `aegis/tools.py:list_source_tree` and `aegis/runner.py:_source_digest_with_details` accept entry/time walk budgets (`50000` entries / `10s`), record `skipped["walk_budget"]`, set `walk_budget_hit`, and make the run incomplete. Test `test_walk_budget_stops_and_marks_incomplete` passes with `max_walk_entries=2`. |
| ASS-W1-05 (Low): stale claim and test-count text | Fixed | `README.md` reports `744 Python tests OK (9 skipped...)` and matches the fresh full run (`Ran 744 tests`, `OK (skipped=9)`). `grep` for `UNPINNED` and `red-team tool` in active docs returns nothing; CLI help now says "authorized, evidence-first assessment platform". Charter G10 distinguishes the smoke contract from a public benchmark corpus. |
| ASS-W1-06 (Low): docs cited untracked review folders | Fixed | Active docs (`docs/PROVENANCE.md`, `docs/UPSTREAM_MAPPING.md`, `docs/EVALUATION.md`, `docs/ROADMAP_V2.md`) describe the external 2026-12-29 attachments; grep for `review-a/` and `review-b/` outside review records returns nothing. |

Also re-checked from round 1 security/product findings that touch assurance:
- Depth-13 and symlink fixtures return `EXIT_INCOMPLETE`, not clean (`CapBypassRegressionTests`).
- Benchmark fixture `source_root` must resolve inside repo `labs/`; absolute, `..`,
  symlink escape, bad asset/kind and unauthorized fixtures fail in `load_cases`.
- Pre-existing `<stem>-artifacts` directory is not deleted; artifacts use
  `tempfile.mkdtemp`.
- `README.md` exit-code row 6, outputs list, and `docs/EVALUATION.md` list the same
  caps/truncation incomplete causes and `6 > 2` precedence implemented in
  `aegis/runner.py`.

## 3. Findings

### ASS-W2-01 — Low — ARTEX upstream snapshot drifted again during the review (ledger says snapshot; drift check reports it as designed)

- Where: `docs/pinned-sources.lock` (ARTEX pin `8afbb505330a84359592dc36db253a7f0a88dfcf`,
  observed 2026-12-29T23:17:26Z).
- Evidence: `python3 scripts/check_pin_drift.py` on 2026-12-29 exited 1 with
  `ARTEX=DRIFT`; live `HEAD`/`main` returned
  `532bf703a430c2878239a021ee66ca1a8574c8bc`. Decepticon, PentAGI and Strix match
  their pins. The lock and `docs/PROVENANCE.md` already state that the pin is a
  timestamped snapshot of a moving default branch and that the drift check reports
  differences without rewriting the lock.
- Why it matters: a reader who re-checks `git ls-remote` on the same day sees a
  different ARTEX SHA. The matrix rows still cite a real pinned commit and the
  limitation is stated, so this does not break the V2-01 acceptance check ("pins
  match or the ledger states the observation time and snapshot status; a documented
  drift check exists").
- Required fix: none required to close Wave 1. For V2-12 (release/regeneration),
  re-pin deliberately with a new UTC timestamp, or pin an immutable tag/commit URL
  and re-verify the compared ARTEX claims against that commit before publishing
  comparative results.
- Acceptance check (future): release notes state the snapshot timestamp and the
  drift check result used for the release matrix.

## 4. Optional notes (not required to close Wave 1)

- `tests/test_pin_drift.py` lets `scripts/check_pin_drift.py` print diagnostic tables
  to stdout during test runs (full-suite log noise; no failing assertion).
- `schemas/run-manifest.schema.json` types the core `coverage_accounting` engine
  fields but leaves the engine object open, so emitted extra fields (`eligible`,
  `listed`, `walk_budget_hit`, `walk_entries`) are accepted but not documented in
  the schema. Adding `additionalProperties: false` plus those typed fields would
  tighten the contract later.
- Benchmark proof-gate negative cases are unit-level on `classify_case` plus the
  real smoke run. No end-to-end subprocess test tampers with a bundle and checks
  the runner exit code; the fix record lists this residual.
- Benchmark runs leave their `*-artifacts-<random>` directory next to `--out` (safe
  by design, never deletes a pre-existing path). No cleanup policy exists for old
  result directories.
- Walk budgets are module constants with helper overrides; no operator CLI flag.
- Depth-pruned directories count as one skipped entry each; subtree file counts are
  unknown because the subtree is not walked (documented in reasons).

## 5. What I did NOT verify

- PostgreSQL tests, Go control plane tests, console typecheck/tests/build, Docker,
  Kubernetes, Playwright, and live LLM/GitHub/Neo4j services.
- The GitHub Actions workflow was not run; only the local benchmark step was run.
- SARIF output was not checked with an external SARIF 2.1.0 validator.
- Upstream commit contents were not reviewed; only pin/drift metadata was checked.
- No independent end-to-end tampered-bundle benchmark subprocess test was written.

## 6. Commands run

- `python3 -m unittest tests.test_truncation_visibility tests.test_benchmark_schema tests.test_pin_drift -v`
  → 42 tests, OK.
- `python3 -m unittest discover -s tests -t .` → `Ran 744 tests in 203.628s`,
  `OK (skipped=9)`, exit 0.
- `python3 benchmarks/run_benchmark.py --out /tmp/r2-ass-full.json` → exit 0,
  `validation_errors: []`, blind passed 2 / unsupported 1, hinted passed 1, all
  supported proof objects present + valid + signed with `REPRODUCED`.
- `python3 benchmarks/run_benchmark.py --out /tmp/r2-ass-blind.json --tracks blind`
  → exit 0, `validation_errors: []`, only `blind` track.
- `python3 scripts/check_pin_drift.py` → exit 1, `ARTEX=DRIFT`, others OK (see
  ASS-W2-01).
- Grep checks for stale `review-a/`, `review-b/`, `300ca2ac`, `UNPINNED`, and
  `red-team tool` in active docs → no matches.

## 7. Verdict

VERDICT: NO FURTHER REQUIRED CHANGES
