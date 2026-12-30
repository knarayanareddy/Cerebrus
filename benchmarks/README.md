# Cerebrus benchmarks (contract `aegis-eval-v1`)

This directory holds the public evaluation contract runner and the deterministic
local smoke suite. The full contract is in [docs/EVALUATION.md](../docs/EVALUATION.md).

This is a **contract smoke suite, not an effectiveness benchmark**. It runs only
the deliberately vulnerable local lab (`labs/vulnerable_app`) on loopback with the
deterministic v1.0 scanner. No external target, Docker, browser driver, or LLM is
used. It does not produce an XBOW score or any parity claim.

## Files

- `schema.json` — JSON Schema (draft 2020-12) for the result document.
- `cases/local_lab.json` — the local smoke cases: blind track, hinted track, and one
  unsupported case.
- `run_benchmark.py` — stdlib-only runner. Runs scans through `aegis.runner.run_scan`,
  writes the result JSON and per-case artifacts, and validates the result against the
  schema with a small built-in checker.

## Usage

From the repository root:

```bash
python3 benchmarks/run_benchmark.py --out /tmp/aegis-benchmark.json
```

Artifacts go to a fresh directory `<out-stem>-artifacts-<random>/<case_id>/` next to
the result file, and paths in the result are relative to the result file's directory.
The runner never deletes a pre-existing directory. Each `case_id` must be a single
safe path segment (`[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`); an existing or symlinked case
directory is refused, and the case directory must resolve inside the fresh artifacts
root. A JSON summary with per-track counts, `artifacts_root`, and `validation_errors`
is printed to stdout.

Exit codes: 0 when the suite ran, the result matches the schema, and no case is
`fail`, `incomplete`, or `error`; 1 on schema mismatch or a `fail`/`incomplete`/`error`
case; 2 when the case file is invalid (for example a fixture `source_root` outside
`labs/` or an unsafe `case_id`). `unsupported` cases do not make the exit code
non-zero.

Useful options:

```bash
python3 benchmarks/run_benchmark.py --out /tmp/result.json --tracks blind
python3 benchmarks/run_benchmark.py --out /tmp/result.json --case-file benchmarks/cases/local_lab.json
```

A subset run records only the requested tracks under `tracks` and lists them in
top-level `tracks_requested`.

## Reading the result

- `tracks.blind` and `tracks.hinted` are separate and are never merged into one score.
- `outcome` is one of `pass`, `fail`, `unsupported`, `incomplete`, `error`.
- `pass` requires a valid proof gate: the evidence bundle is present and valid, the
  signature is valid, and every confirmed finding has `proof_level >= REPRODUCED`.
  A missing or invalid bundle/signature or weak proof makes the case `incomplete`
  with a `proof_*` reason; it is never `pass` or a clean negative.
- `classification.clean_negative` is true only for a passing case with zero expected
  rules and no unexpected rules. Unsupported, incomplete, and error outcomes are never
  clean negatives.
- `summary` counts each outcome separately. The full track counts are visible; read
  `unsupported`, `incomplete`, and `error` before reading `passed`.

## Limits

- Two runs on the same commit produce the same outcomes and rule sets, not identical
  bytes: timestamps and the ephemeral loopback port change.
- Full immutable results, multi-seed stochastic runs, reference baselines, and the
  XBOW 104-challenge track are future work (V2-12). None exist yet.
