# v2 Wave 1 — Review Loop Summary

Date: 2026-12-29. Wave 1 items: V2-01 (truth, pins, capability matrix), V2-02
(evaluation contract and local smoke runner), V2-05 (truncation visibility and exit
status) from `docs/ROADMAP_V2.md`.

## Result

**Wave 1 is closed.** The third round of fresh reviewers returned
`NO FURTHER REQUIRED CHANGES` from all three roles. Optional low notes remain; none
blocks the wave.

## Rounds

| Round | Security | Assurance | Product | Records |
|---|---|---|---|---|
| 1 | CHANGES REQUIRED (1 High, 2 Medium, 2 Low) | CHANGES REQUIRED (1 High, 3 Medium, 2 Low) | CHANGES REQUIRED (1 High, 4 Medium, 1 Low) | `v2-wave-1-round-1-*.md`, `v2-wave-1-round-1-fixes.md` |
| 2 | CHANGES REQUIRED (1 High: `case_id` path escape) | NO FURTHER REQUIRED CHANGES | NO FURTHER REQUIRED CHANGES | `v2-wave-1-round-2-*.md`, `v2-wave-1-round-2-fixes.md` |
| 3 | NO FURTHER REQUIRED CHANGES | NO FURTHER REQUIRED CHANGES | NO FURTHER REQUIRED CHANGES | `v2-wave-1-round-3-*.md` |

## What Wave 1 changed

- **V2-01**: README, charter, provenance, and upstream mapping now separate the
  default deterministic scanner, optional adapters, and roadmap. All four upstream
  SHAs are pinned as a timestamped snapshot (`2026-12-29T23:17:26Z`) in
  `docs/pinned-sources.lock`; `scripts/check_pin_drift.py` reports drift without
  rewriting the lock. Every capability-matrix row cites an existing path or a
  documented absence. Stale "red-team tool" and "UNPINNED" wording is fixed,
  including `aegis --help`.
- **V2-02**: `docs/EVALUATION.md` and `benchmarks/` add schema `aegis-eval-v1`, four
  deterministic local lab cases, blind/hinted tracks, and a stdlib runner. A `pass`
  requires a present, valid, signed evidence bundle and proof at or above
  `REPRODUCED`. Case files are confined to `labs/`; `case_id` must be one safe path
  segment; artifacts use a fresh temp directory. A CI smoke step runs the suite.
- **V2-05**: scans now account for discovered, selected, scanned, skipped,
  truncated, and unscanned files. Depth, symlink, size, unreadable, binary,
  walk-budget, list-cap, and digest-cap limits set the run incomplete. Exit code 6
  (incomplete) takes precedence over findings (exit 2). The manifest schema, JSON,
  Markdown, SARIF, and remediation guard carry the accounting. Walk budgets:
  50,000 entries / 10 s for listing and digest.
- **Checks**: `python3 -m unittest discover -s tests -t .` gives 750 tests OK
  (9 skipped: PostgreSQL-only without the test venv, console build check without
  `console/dist`). Benchmark full and `--tracks blind` runs exit 0 with
  `validation_errors: []`. `go`, PostgreSQL, console, Docker, Kubernetes, GitHub
  Actions, and live services were not run here.

## Residual low notes (not required for Wave 1)

1. `aegis/agents.py:_record_accounting` swallows accounting write exceptions; the
   other coverage path still fails closed. A fault-injection test would harden it.
2. Benchmark `hints` strings are copied to result JSON without a length cap or
   redaction (operator-supplied case files).
3. Walk budgets are module constants with helper overrides; no operator CLI flag.
4. The source-digest walk excludes symlinks without counting them; the listing walk
   counts them and marks the run incomplete.
5. ARTEX default branch moves; the pin is a snapshot. `check_pin_drift.py` reports
   drift (exit 1) until the next release re-pin.
6. `tests/test_pin_drift.py` prints comparison tables during test runs.
7. README test-count wording could carry a date; the mapping's deferred benchmark
   line could mention the smoke contract.

## Program status

Wave 1 of four is closed. Waves 2-4 (fencing and idempotency, crypto/sandbox/port
scope, deployment/release verification, planner-worker engine, memory/graph loop,
recording proxy/browser/real tools, behavioral proof/autofix, public benchmarks,
identity/tenancy, fuzzing, scale drills) are **not started**. Cerebrus is not yet
production ready and not yet comparable to the four reference projects in autonomous
capability. No claim of parity or production readiness is made.
