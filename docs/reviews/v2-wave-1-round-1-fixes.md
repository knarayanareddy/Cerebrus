# v2 Wave 1 — Round 1 Fix Record

Date: 2026-12-29. Fixes for the round 1 reviews
(`v2-wave-1-round-1-{security,assurance,product}.md`). Fixers were separate agents
with disjoint file ownership; the orchestrator made the CLI help and roadmap wording
edits.

## Fixes by finding

| Finding | Severity | Fix | Evidence |
|---|---|---|---|
| SEC-W1-01 | High | Depth-pruned and symlinked entries now count as unscanned scope. They add truncation reasons and set `incomplete=true` in the listing, agent reasons, empty-candidates path, manifest, reports, SARIF, and exit code. `source.list` keeps its old `truncated` meaning (list cap only) and adds an explicit `incomplete` flag. | `aegis/tools.py`, `aegis/agents.py`, `aegis/report.py`; new tests in `tests/test_truncation_visibility.py`: depth-13 file, symlinked dir/file, empty eligible set with skipped scope |
| ASS-W1-01 | High | `schemas/run-manifest.schema.json` now types `coverage_accounting` and `truncation_reasons` and lists them as required. A test validates real clean and truncated manifests against the schema. | `schemas/run-manifest.schema.json`, `tests/test_truncation_visibility.py` |
| ASS-W1-04 | Medium | `list_source_tree` and `_source_digest_with_details` now have a walk budget (`MAX_SOURCE_WALK_ENTRIES = 50000`, `MAX_SOURCE_WALK_SECONDS = 10`, overridable in helpers). Hitting it records `skipped.walk_budget`, sets `walk_budget_hit`, and makes the run incomplete. | `aegis/tools.py`, `aegis/runner.py`; walk-budget tests in `tests/test_truncation_visibility.py` |
| SEC-W1-02 / ASS-W1-03 | Medium | `classify_case` now requires proof for `pass`: bundle present, valid, signature valid, every confirmed finding `proof_level >= REPRODUCED`. Missing or weak proof gives `incomplete` with a `proof_*` reason; it never counts as `pass`, complete, or clean negative. `run_benchmark.py` exits 1 when schema fails or a case is `fail`/`incomplete`/`error`; `unsupported` is allowed. Documented in `docs/EVALUATION.md`. | `benchmarks/run_benchmark.py`, `benchmarks/README.md`, `docs/EVALUATION.md`; 23 tests in `tests/test_benchmark_schema.py` include tampered bundle, invalid signature, missing bundle, `OBSERVED`, `CORROBORATED` |
| SEC-W1-03 | Medium | Fixture `source_root` must be relative and resolve inside repo `labs/`. Absolute paths, `..`, symlink escapes, unknown kinds, bad `repo:` assets, and missing directories fail before any scan. The `authorized` flag alone is not trusted. | `benchmarks/run_benchmark.py`; escape tests in `tests/test_benchmark_schema.py` |
| SEC-W1-04 | Low | Benchmark artifacts use `tempfile.mkdtemp(prefix="<stem>-artifacts-")`; the runner never deletes a pre-existing folder. | `benchmarks/run_benchmark.py`; test keeps a pre-existing `result-artifacts/keep.txt` |
| SEC-W1-05 / PROD-W1-01 | High | Re-observed all four upstream SHAs in one run at 2026-12-29T23:17:26Z: Decepticon `4a2fe170…`, PentAGI `bfe9bf15…`, Strix `0477eb6d…`, ARTEX `8afbb505330a84359592dc36db253a7f0a88dfcf`. The lock and mapping describe pins as timestamped snapshots of moving default branches and point to a drift check script. Old ARTEX SHA `300ca2ac` removed. | `docs/pinned-sources.lock`, `docs/UPSTREAM_MAPPING.md`, `docs/PROVENANCE.md`; `scripts/check_pin_drift.py`; `tests/test_pin_drift.py` (6 tests) |
| ASS-W1-02 | Medium | `--tracks blind` subset runs are supported. Schema requires `tracks_requested` (one or more of `blind`/`hinted`) and at least one track in `tracks`; validator supports `minProperties`. Every documented benchmark command exits 0 and validates. | `benchmarks/run_benchmark.py`, `benchmarks/schema.json`, `benchmarks/README.md`, `docs/EVALUATION.md`; tests in `tests/test_benchmark_schema.py` |
| PROD-W1-02 | Medium | Replaced nonexistent `tests/test_egress_scope.py` with existing `tests/test_egress.py` and `tests/test_scope.py`; verified all cited paths exist. | `docs/UPSTREAM_MAPPING.md` |
| PROD-W1-03 / ASS-W1-05 | Medium/Low | README now reports the full suite count after fixes, notes the benchmark smoke step, and links `docs/EVALUATION.md`. Charter G10 says a deterministic smoke contract exists, with no public benchmark corpus, comparative results, or chaos harness yet. Stale "red-team tool" and "UNPINNED" wording fixed in `README.md`, `docs/PRODUCT_CHARTER.md`, `AGENTS.md`, `THIRD_PARTY_NOTICES.md`, `docs/LICENSE_DECISION.md`, and `aegis/cli.py` help. | `README.md`, `docs/PRODUCT_CHARTER.md`, governance files, `aegis/cli.py:59` |
| PROD-W1-04 | Medium | README exit-code row 6 and outputs list now include caps/truncation and the new manifest/JSON/SARIF fields, and state that incomplete (6) takes precedence over findings (2). `docs/EVALUATION.md` lists the same incomplete causes and precedence. | `README.md`, `docs/EVALUATION.md` |
| PROD-W1-06 / ASS-W1-06 | Low | Removed untracked `review-a/` / `review-b/` path references from repo docs. The inputs are described as the two external review attachments dated 2026-12-29. | `docs/PROVENANCE.md`, `docs/UPSTREAM_MAPPING.md`, `docs/EVALUATION.md`, `docs/ROADMAP_V2.md` |

## Notes and residuals

- Walk budgets are module constants with helper overrides; no operator CLI flag yet.
- Depth-pruned directories count as one skipped entry each; subtree files are not
  walked, so their count is unknown by design.
- The source-digest walk still excludes symlinks without counting them; the listing
  path counts them and marks the run incomplete.
- Benchmark proof-gate tests are unit-level plus the real smoke run. No end-to-end
  tampered-bundle subprocess test was added.
- PostgreSQL, Go, console, Docker/Kubernetes, live services, and GitHub Actions were
  not run for this fix round.

## Checks run

- `python3 -m unittest discover -s tests -t .` — see final count below.
- `python3 benchmarks/run_benchmark.py --out /tmp/bench-fix.json` — exit 0,
  `validation_errors: []`.
- `python3 benchmarks/run_benchmark.py --tracks blind ...` — exit 0.
- `python3 scripts/check_pin_drift.py` — all four pins match, exit 0.
- `python3 -m unittest tests.test_pin_drift -v` — 6 OK.
- `python3 -m py_compile` / `python3 -m aegis --help` wording check.
