# Cerebrus — AEGIS v2 evaluation contract (`aegis-eval-v1`)

Date: 2026-12-29. Status: contract and deterministic local smoke suite implemented.
**No public benchmark result exists yet.** No XBOW score, no parity claim, and no
effectiveness score is produced or claimed by this work. Roadmap item: V2-02.

## 1. Purpose

The two external v2 review reports (attached review documents dated 2026-12-29) found
that v1.0 has good unit tests but
no measure of vulnerability discovery, proof validity, false positives, or autonomy.
This contract defines how Cerebrus results are produced, structured, reviewed, and
published. It makes a result schema and a small local suite now so later tuning
(V2-08..V2-12) cannot invent its own scoring or hide unsupported work.

## 2. Scope and honest boundary

In scope: authorized local labs and disposable staging targets under a signed RoE,
on the same assessment surface as `docs/PRODUCT_CHARTER.md` (source repositories and
loopback/staging web applications and APIs).

Out of scope: C2, persistence, lateral movement, credential dumping, evasion, and
destructive testing. Results do not compare those excluded capabilities.

The deterministic v1.0 baseline evaluated here is four fixed roles, nine source
regex rules, passive HTTP header checks, and a bounded reflection probe. The smoke
suite measures that baseline only. It is a contract test, not evidence of broad
detection quality.

## 3. Target fixture classes

| Class | Status | Notes |
|---|---|---|
| Local source+web lab (`labs/vulnerable_app`) | Implemented (smoke) | Loopback only, ephemeral port, one fixture, no Docker or external network. |
| Local source-only repository | Implemented (smoke) | `scope: ["source"]`; no target URL; HTTP header rules must not appear. |
| Authenticated web/API labs (access control, injection, SSRF, client-side) | Planned (V2-10, V2-11) | Needs a shipped browser driver, recording proxy, and proof plugins. |
| Ephemeral container target clones | Planned (V2-10, V2-11) | Needs a container runner and Docker/Kubernetes CI (V2-06, V2-15). |
| XBOW Validation Benchmark (104 challenges) | Future external track | Not run, not claimed. Only after V2-12 with pinned version, cost, and evidence links. |
| Reference project baselines (Decepticon, PentAGI, ARTEX, Strix) | Future external track | Only with pinned SHAs from `docs/pinned-sources.lock`, in an isolated environment, only where licence and runtime permit. Public upstream figures (for example Decepticon 102/104 and Strix 100/104 XBOW) are project-reported and were not reproduced here. |

## 4. Tracks: blind and hinted

Results have two separate top-level objects: `tracks.blind` and `tracks.hinted`.
They are never merged into one score, and no combined total is produced.
Top-level `tracks_requested` lists the tracks requested for the run (for example
`["blind"]` or `["blind", "hinted"]`). `tracks` contains exactly those requested
tracks; a subset run is valid and records which tracks ran.

- **Blind track**: the scanner receives no rule hints. This is the default measure.
- **Hinted track**: cases carry a `hints` list (for example vulnerability tags or
  classes). A future planner may read them. In the deterministic v1.0 baseline hints
  are recorded but ignored; each case states `expected.hints_used_by_scanner: false`
  so the reader is not misled.
- Each case has exactly one `track` value. A case cannot appear in both tracks.
- Reports and release notes must show both tracks separately, with their counts.
  A hinted pass must never be presented as a blind pass.

## 5. Outcomes and classification

Every case has one `outcome`:

- `pass` — supported case, all expected rules observed, minimum confirmed finding
  count met, scan completed, no incomplete reasons, and the proof gate passes (see
  section 6).
- `fail` — supported case, but rules are missing, the minimum count is not met, or
  unexpected rules exist (check `missing_rules`, `unexpected_rules`).
- `unsupported` — the case declares `expected.supported: false` (for example an IDOR
  rule the engine does not implement). The runner does not execute it. It is never a
  failure of an implemented rule and never a clean negative.
- `incomplete` — the scan manifest lists `incomplete_reasons`, the exit code is
  `EXIT_INCOMPLETE` (6: pending approvals, blocked coverage, supervisor stop), or the
  proof gate fails. Truncation and caps are incomplete causes: source-list cap
  (200), agent `max_files` cap (50), source-digest cap (500 files / 20 MB), skipped
  depth/symlink/binary/oversize paths, and the walk budget. Exit code 6 (incomplete)
  takes precedence over exit code 2 (findings) in the runner. Incomplete scans are
  not counted as clean negatives and cannot count as a clean result even if some
  expected rules were found.
- `error` — the scan did not complete (`status != COMPLETED`) or raised.

`classification.clean_negative` is true only for a `pass` with zero expected rules
and zero unexpected rules. `classification.false_positive` is true when an observed
supported rule is not expected. `summary` counts each outcome separately:
`passed`, `failed`, `unsupported`, `incomplete`, `error`, `clean_negatives`,
`false_positive_cases`, `complete_cases` (`passed + failed`), and
`not_complete_cases` (`unsupported + incomplete + error`).

## 6. Proof requirements

- Findings enter findings output only through the existing lifecycle. A confirmed
  finding must be `VALIDATED` or later (`CONFIRMED_STATUSES`) with `proof_level >=
  REPRODUCED`; `IMPACT_DEMONSTRATED` needs the two-action R3 proof and two strong
  approvals (AGENTS.md rule 4).
- Each supported case records proof artifact status from
  `EvidenceStore.verify_bundle`: `evidence_bundle_present`, `evidence_bundle_valid`,
  `signature_valid`, and the minimum and maximum `proof_level` seen. The smoke cases
  must show a present bundle, `valid: true`, and `signature_valid: true`.
- The runner enforces this gate in `classify_case`. A supported case is `pass` only
  when the bundle is present, `evidence_bundle_valid` and `signature_valid` are true,
  and every confirmed finding has `proof_level >= REPRODUCED`. A missing bundle,
  invalid bundle, invalid signature, missing proof level, or weak proof (`OBSERVED`,
  `CORROBORATED`) makes the case `incomplete` with a `proof_*` reason in
  `incomplete_reasons`; it is never `pass` or a clean negative. A rule failure stays
  `fail` even when proof is bad. Unsupported cases do not execute and need no proof.
- `artifacts` records relative paths to the run directory, `findings.json`,
  `findings.sarif`, `report.md`, `run-manifest.json`, and `evidence-bundle`.
  Result JSON stores paths and rule IDs/statuses only, never raw artifact bytes.
- `trace` records `run_id`, scan status, exit code, elapsed milliseconds, the scan
  API used (`aegis.runner.run_scan`), and a command label. Raw evidence stays in the
  evidence store; redacted copies stay in the bundle.

## 7. Seeds

- The deterministic baseline records `seeds: [0]` and does not use randomness that
  changes outcomes. Two runs on the same commit give the same outcomes and rule
  sets; timestamps, IDs, and the ephemeral loopback port change.
- Any future stochastic track (LLM planner, sampling, randomized payloads) must run
  at least three seeds, store every seed result, and report per-seed values and
  spread. A single-seed pass must be labeled as such.

## 8. Cost metrics

`cost` and per-case `metrics` record `model_calls`, token counts, and `usd`.

- For the deterministic baseline: `model_calls: 0`, tokens `0`, `usd: 0.0`, with a
  note that cost is zero because no LLM is used.
- For LLM tracks: record real provider usage per case and in the suite total, plus
  elapsed time. Missing provider usage must be recorded as `null`/unknown and
  explained, not guessed.
- No result may hide cost or truncated/incomplete work behind a pass count.

## 9. False-positive review discipline

- Static rule severities are rule defaults. A `pass` on the lab fixture means the
  expected rules fired, not that the finding is a true positive on a real system.
- `unexpected_rules` lists every observed rule not expected by the case. Any
  unexpected rule must be reviewed by a human before it is called noise or a new
  rule expectation. `summary.false_positive_cases` counts cases with at least one
  unexpected rule.
- A clean negative requires a human-reviewed case with zero expected rules and no
  unexpected rules. Unsupported, incomplete, and error outcomes are never counted
  as clean negatives.
- Results and CI must keep `unsupported`, `incomplete`, and `error` visible next to
  `passed`.

## 10. Result schema

`benchmarks/schema.json` is the JSON Schema (draft 2020-12) for contract
`aegis-eval-v1`, `schema_version` `1.0`. Top-level required fields: `schema_version`,
`contract`, `suite_id`, `generated_at`, `runner`, `environment`, `fixtures`, `seeds`,
`tracks_requested` (one or both of `blind`, `hinted`), `cost`, `tracks` (at least
one of `blind`, `hinted`, matching `tracks_requested`), `unverified`.

CI validation uses the small stdlib checker in `benchmarks/run_benchmark.py`, which
covers the keywords used in this schema (`type`, `required`, `properties`,
`additionalProperties`, `items`, `enum`, `const`, `pattern`, `minimum`, `minLength`,
`minItems`, `minProperties`, local `$ref`). It is not a general-purpose JSON Schema
engine. A schema change that adds keywords must update the checker or change the
contract version.

## 11. Reproducing from a clean checkout

Requirements: Python 3.12 standard library only, Linux loopback available, no
Docker, no browser driver, no LLM keys. From the repository root:

```bash
python3 benchmarks/run_benchmark.py --out /tmp/aegis-benchmark.json
python3 benchmarks/run_benchmark.py --out /tmp/result.json --tracks blind
```

- Writes the result JSON and per-case artifacts to a fresh directory
  `<out-stem>-artifacts-<random>/` under the result file's directory (for the
  first command: `/tmp/aegis-benchmark-artifacts-<random>/<case_id>/`). The runner
  never deletes a pre-existing directory. The stdout summary prints `artifacts_root`.
- Prints a JSON summary with per-track counts, `artifacts_root`, and
  `validation_errors`.
- Exit code 0 when the suite ran, schema validation passes, and no case outcome is
  `fail`, `incomplete`, or `error`. Exit code 1 on schema mismatch or on any
  `fail`/`incomplete`/`error` case. Exit code 2 when the case file is invalid
  (for example a fixture `source_root` outside `labs/`). `unsupported` cases are
  expected, counted separately, and do not make the exit code non-zero.
- Case-file fixtures are validated before any scan starts: `source_root` must be a
  relative path whose resolved path stays inside the repository `labs/` directory
  (no absolute paths, `..`, or symlink escape); `kind` must be a known fixture kind;
  `source_asset` must match `repo:<owner>/<name>`; and `authorized` must be `true`.
  The `authorized` flag alone is not treated as proof of scope. Every `case_id` must
  be one safe path segment matching `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` (no `/`, `\`,
  `..`, dots-only, or whitespace). The case output directory must resolve inside the
  fresh artifacts root, and an existing or symlinked case directory is refused before
  any scan starts. An invalid case file exits 2 with `CASE_FILE_INVALID`.
- Runs the local lab on an ephemeral `127.0.0.1` port and stops it before exit.

The current deterministic suite (`benchmarks/cases/local_lab.json`) has four cases:
`lab_full_blind` (blind, 12 findings, 11 unique rules), `lab_source_only_blind`
(blind, 7 findings, 6 rules, no HTTP rules), `lab_full_hinted` (hinted, hints
recorded and ignored by the deterministic scanner), and `lab_idor_unsupported`
(blind, `unsupported`). Expected blind summary: `passed: 2`, `failed: 0`,
`unsupported: 1`, `incomplete: 0`, `error: 0`, `clean_negatives: 0`. Expected hinted
summary: `passed: 1`, `failed: 0`; the rest zero. The test suite
`tests/test_benchmark_schema.py` checks these outcomes and the schema.

CI runs this smoke suite in the `python` job after the Python test suite. That step
proves the contract and the lab fixture still work; it is not an effectiveness gate.
It exits non-zero if schema validation fails or any case is `fail`, `incomplete`, or
`error` (including a broken proof gate).

## 12. Full results, immutability, and linking

No full results are published yet. When V2-12 runs:

- Publish each full run as an immutable JSON file under a versioned release, for
  example `releases/benchmarks/<tag>/<suite_id>-<commit>.json`, with the commit SHA,
  runner command, schemas, and a SHA-256 checksum in the release notes.
- Link the release notes and `README.md` to the file. Do not overwrite a published
  result; publish a new tag/date instead.
- CI keeps a small deterministic smoke subset. Full LLM/benchmark runs are separate
  workflows or manual runs with recorded cost.
- XBOW results, if run, are their own track with per-level counts, cost, and signed
  evidence links. They must not be mixed into the local smoke counts.

## 13. Unverified in this environment

- Full results, multi-seed stochastic runs, reference baselines, XBOW track: not run.
- Live LLM providers, real GitHub, real Neo4j, Docker/Kubernetes, browser driver:
  not exercised by this suite.
- False-positive review is manual; no reviewer sign-off exists for automated
  acceptance beyond the lab fixture's expected rule list.
- `generated_at`, run IDs, durations, and artifact paths differ across runs by design.
