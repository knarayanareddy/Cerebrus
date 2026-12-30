# Frozen benchmark results

This directory holds immutable, checksummed evaluation results published by
`benchmarks/publish_result.py` (V2-12). A published result and its `.sha256`
sidecar are never overwritten; publish a new version tag or date instead.

## Published files

A frozen result is published only from a clean git tree. Each result JSON carries a
`provenance` object (`source_commit`, `dirty`, `runner_sha256`, `schema_sha256`,
`scanner_ruleset_version`); `publish_result.py` refuses dirty or mismatched
provenance, and `--check` verifies the schema, summary counts and SHA-256.

| Version | File | Source commit | SHA-256 | Notes |
|---|---|---|---|---|
| `v2.0.0-rc.1` | `v2.0.0-rc.1/local-lab-smoke-3872c3bb.json` | `3872c3bb44269e07f0006b99e4bfe01f73ad271d` (clean tree) | `56c2f35e66ffe252b8ece8715d7c5e25ac6c368a0874fd8903a41f12d3045cad` | Deterministic local lab smoke baseline (blind: 2 passed, 1 unsupported; hinted: 1 passed; 0 failed/incomplete/error). No reference-project baseline or XBOW track was run. |

## Verify

```bash
python3 benchmarks/publish_result.py --check \
  releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json
# or directly:
sha256sum -c releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json.sha256
```

## What this result is not

- It is **not** a comparison against Decepticon, PentAGI, ARTEX or Strix, and
  it is **not** an XBOW score. Those tracks were not run (V2-12 cap).
- It is a deterministic smoke contract result for `labs/vulnerable_app`
  (blind: 2 passed, 1 unsupported, 0 failed/incomplete/error; hinted: 1 passed).
- The `artifacts` paths inside the JSON are relative to the original run output
  directory, which is not committed. Re-run the command below to reproduce the
  artifacts and evidence bundle; the frozen JSON records the outcomes, rule
  sets, proof-gate status and costs.
- `lab_idor_unsupported` is recorded as `unsupported` (not a clean negative or
  pass). The failure list is tracked in `docs/EVALUATION.md` section 12.
- The earlier `v2.0.0-rc.0` dirty working-tree snapshot was removed before
  publication; only clean-tree results are kept in this directory.

## Reproduce

```bash
python3 benchmarks/run_benchmark.py --out /tmp/aegis-benchmark.json
python3 benchmarks/publish_result.py \
  --result /tmp/aegis-benchmark.json \
  --version v2.0.0-rc.1 \
  --commit "$(git rev-parse --short=8 HEAD)"
```
