# v2 Wave 1 — Round 2 Fix Record

Date: 2026-12-29. Fixes for `docs/reviews/v2-wave-1-round-2-security.md`.
The round 2 Assurance and Product reviews returned
`NO FURTHER REQUIRED CHANGES`. The round 2 Security review returned
`CHANGES REQUIRED` with one High finding, `SEC-W2-01`.

| Finding | Severity | Fix | Evidence |
|---|---|---|---|
| SEC-W2-01 | High | Benchmark `case_id` must be one safe path segment: `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`. `validate_case_id()` runs in `load_cases` and `run_cases`. `prepare_case_output_dir()` requires the resolved case directory to stay inside the resolved artifacts root and refuses existing or symlinked directories. Unsafe case files fail with `CASE_FILE_INVALID` and exit 2 before any scan. Schema, README, and `docs/EVALUATION.md` state the rule. | `benchmarks/run_benchmark.py`, `benchmarks/schema.json`, `benchmarks/README.md`, `docs/EVALUATION.md`; 6 new tests (29 total) in `tests/test_benchmark_schema.py` cover absolute, `..`, `a/b`, backslash, empty, whitespace, NUL, over-length IDs, pre-existing `report.md` untouched, existing-directory refusal, and symlink refusal |

## Checks run

- `python3 -m unittest tests.test_benchmark_schema -v` — 29 OK.
- `python3 benchmarks/run_benchmark.py --out /tmp/bench-fix2.json` — exit 0,
  `validation_errors: []`.
- `python3 benchmarks/run_benchmark.py --out /tmp/bench-fix2b.json --tracks blind` —
  exit 0, `validation_errors: []`.
- `python3 -m unittest discover -s tests -t .` — `Ran 750 tests`, `OK (skipped=9)`.
- README test count updated to 750.

## Optional round 2 notes left open

- `aegis/agents.py:_record_accounting` still swallows accounting write exceptions;
  coverage still fails closed through the other path. A fault-injection test would
  harden it.
- Benchmark `hints` strings are copied to result JSON without a length cap or
  redaction. Operator-supplied case files only.
- Upstream default branches move. The ARTEX pin is a snapshot and the drift script
  reports the difference; re-pin at release.
- `tests/test_pin_drift.py` prints comparison tables during test runs (cosmetic).
