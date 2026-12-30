# v2 Wave 1 — Round 2 Security Architecture Review

Date: 2026-12-29
Scope: Wave 1 items V2-01 (truth/pins/capability matrix), V2-02 (evaluation contract and
local smoke runner), V2-05 (truncation visibility and exit status). Re-review after
`docs/reviews/v2-wave-1-round-1-fixes.md`.
Worktree: commit `da94e36c` plus uncommitted Wave 1 and fix-round changes
(`git status --short`). Reviewer: fresh Security Architecture Critic; did not write the
Wave 1 code or fixes.

Files inspected: current `aegis/tools.py`, `aegis/agents.py`, `aegis/runner.py`,
`aegis/coverage.py`, `aegis/report.py`, `aegis/cli.py`, `aegis/remediation.py`,
`schemas/run-manifest.schema.json`, `benchmarks/run_benchmark.py`,
`benchmarks/schema.json`, `benchmarks/README.md`, `docs/EVALUATION.md`,
`docs/pinned-sources.lock`, `scripts/check_pin_drift.py`, `tests/test_truncation_visibility.py`,
`tests/test_benchmark_schema.py`, `tests/test_pin_drift.py`, `README.md`,
`docs/PRODUCT_CHARTER.md`, `docs/UPSTREAM_MAPPING.md`, `docs/PROVENANCE.md`, `AGENTS.md`,
`THIRD_PARTY_NOTICES.md`, `docs/LICENSE_DECISION.md`, `.github/workflows/ci.yml`.

## 1. Round 1 findings status

| Finding | Status | Evidence |
|---|---|---|
| SEC-W1-01 (High) depth/symlink skip clean bypass | **Fixed** | `aegis/tools.py:list_source_tree` counts `max_depth`, `symlink`, `walk_budget` in `unscanned` and sets `incomplete=unscanned>0`; `aegis/agents.py` turns every non-zero skip class into a reason, sets `incomplete_scan`, and marks coverage `blocked`; `aegis/runner.py` exits 6 on incomplete. `tests.test_truncation_visibility.CapBypassRegressionTests` and benchmark tests pass (27 tests OK). |
| SEC-W1-02 (Medium) proof gate ignored | **Fixed** | `benchmarks/run_benchmark.py:proof_gate` + `classify_case` now require present/valid bundle, valid signature, and `min_proof_level >= REPRODUCED`. Direct calls with tampered bundle, `OBSERVED` proof, or `None` proof all return `incomplete`. |
| SEC-W1-03 (Medium) fixture `source_root` escape | **Fixed for `source_root`; same class still open for `case_id` (SEC-W2-01)** | `resolve_fixture_root` rejects absolute paths, `..`, and resolved paths outside `labs/`; `load_cases` validates kind, `source_asset`, and fixture existence; escape tests pass. But `case_id` is still used as a path without validation. |
| SEC-W1-04 (Low) unsafe `--out` cleanup | **Fixed** | `benchmarks/run_benchmark.py:main` uses `tempfile.mkdtemp(prefix=..., dir=out_path.parent)` and no longer calls `rmtree` on a pre-existing folder; the pre-existing-directory test passes. |
| SEC-W1-05 (Low) pin drift | **Fixed** | `docs/pinned-sources.lock` records all four SHAs with one UTC observation timestamp (`2026-12-29T23:17:26Z`) and a snapshot rule; `scripts/check_pin_drift.py` is read-only and reports drift. `python3 scripts/check_pin_drift.py` returned all four `OK` during this review. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Governance, positioning, provenance | 7/10 | Pins are timestamped, old SHA removed, drift check exists and matched at review time; honest limits kept. |
| Fail-closed truncation and clean-result guarantee | 7/10 | Depth, symlink, empty-candidate, and walk-budget cases now force incomplete exit 6 and blocked coverage; round-1 bypass is closed. |
| Evidence and benchmark result integrity | 7/10 | Proof gate is enforced in classification and exit code; tampered/missing/weak proof cannot pass. |
| Authorized-use boundary and path containment in benchmark tooling | 4/10 | `source_root` is contained, but `case_id` from the same untrusted case file is joined to the artifacts path. Absolute or `..` values write outside the artifacts root and overwrite existing files (SEC-W2-01). |
| Secrets and result data handling | 7/10 | Result JSON still records rule IDs, statuses, and paths only; no secret leak found. |
| CI workflow safety | 8/10 | The only CI change is still one loopback smoke step in the existing `python` job; permissions and pinned actions are unchanged. |
| Test quality for the new behavior | 7/10 | 42 new tests pass (truncation, benchmark, pin drift); none covers `case_id` path containment. |

## 3. Findings

### SEC-W2-01 — High — Benchmark `case_id` from an untrusted/changed case file is used as a filesystem path; absolute or `..` values write and overwrite files outside the artifacts root

- Where: `benchmarks/run_benchmark.py:load_cases` (validates `case_id` only as a
  non-empty truthy value, around lines 330-337) and `run_cases`
  (`case_out = artifacts_root / case_id`, `case_out.mkdir(parents=True, exist_ok=True)`,
  around lines 430-437; `run_scan(..., out_dir=case_out)` around line 470).
- Evidence (reproduced in this review from the workspace on 2026-12-29):
  - Built a temporary case file from `benchmarks/cases/local_lab.json` with
    `case_id` set to the absolute path of a separate temp directory
    (`/tmp/w2sec2-.../outside-target`) that already contained `report.md` with
    `PRE-EXISTING CONTENT`.
  - `load_cases` accepted it (`load_cases accepted absolute case_id:
    /tmp/aegis-w2-case-escape` in the first probe; the second probe ran a supported
    source case through `run_cases`).
  - After `run_cases`, `outside-target/` contained
    `aegis.db`, `evidence-bundle/`, `evidence-store/`, `findings.json`,
    `findings.sarif`, `report.md`, and `run-manifest.json`. The pre-existing
    `report.md` was replaced with `# AEGIS report — run run_...`.
  - A relative `case_id` with `..` (for example `../../target`) resolves outside
    `artifacts_root` the same way because `Path(base) / "..."` is not checked for
    containment.
- Why it matters: Round 1 required fixture containment because a case file can be
  modified in a PR or copied from an untrusted source. The fix closed `source_root`
  but left the second case-file path input open. A modified case file can now make
  the runner create directories and write or overwrite fixed-name files (`report.md`,
  `findings.json`, `findings.sarif`, `run-manifest.json`, `aegis.db`, evidence files)
  anywhere the running user can write. This contradicts the `docs/EVALUATION.md`
  containment claim and the local-lab-only boundary in `AGENTS.md` rule 1.
- Required fix:
  - In `load_cases`, require `case_id` to be a single safe path segment, for example
    `^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$` (no `/`, no `\`, no `..`, not absolute, not
    empty, not `.`/`..`). Reject duplicates and unsafe values before any scan.
  - In `run_cases`, still verify `(artifacts_root / case_id).resolve()` stays inside
    `artifacts_root.resolve()`, and refuse to use an already-existing directory or
    symlink for `case_out` (for example fail if `case_out.exists()` after
    `case_out.parent.mkdir(parents=True, exist_ok=True)`), so a pre-existing
    directory cannot be overwritten even by a safe-looking id.
  - Do not derive `engagement_id` from an unvalidated `case_id`; with the safe
    pattern above it is bounded, or hash the id.
  - Add tests in `tests/test_benchmark_schema.py`: `case_id` values `/tmp/x`,
    `../x`, `a/b`, `..`, `""`, and a symlink case directory are rejected by
    `load_cases`/`run_suite` before any scan; an existing `case_out` directory is
    not overwritten; the default case file still passes.
- Acceptance check: the reproduction above fails at `load_cases` with a clear
  `CASE_FILE_INVALID` error; no directory or file is created outside
  `artifacts_root`; a pre-existing `report.md` is unchanged; default smoke exits 0
  with `validation_errors: []`.

## 4. Optional notes (not required to close this round)

- `aegis/agents.py:_record_accounting` still swallows write exceptions
  (`except Exception: pass`, round 1 optional note). The in-memory reasons still set
  coverage `blocked` and the runner adds its own incomplete reason if coverage is
  missing, so this did not reopen a clean bypass in review; a fault-injection test
  would harden it.
- `benchmarks/run_benchmark.py` copies case-file `hints` strings verbatim into the
  result JSON with no size cap or redaction. With `case_id` fixed, this is at most a
  low data-hygiene issue for operator-supplied case files; consider bounding length
  and running `redact_text` in a later cleanup.
- `docs/EVALUATION.md` should mention the `case_id` rule after it is fixed, next to
  the existing fixture-validation bullet.
- The pin drift script matches now; because upstream default branches move, a future
  drift result is expected behavior of the snapshot rule, not a lock defect.

## 5. Not verified

- Did not run the full Python suite (`744` tests per the fix record); ran
  `tests.test_truncation_visibility`, `tests.test_benchmark_schema`, and
  `tests.test_pin_drift` (42 tests OK), plus `CapBypassRegressionTests` and the
  benchmark tests again (27 tests OK).
- Did not run the GitHub Actions workflow, PostgreSQL/Go/console checks, Docker,
  Kubernetes, browser driver, or live LLM/GitHub/Neo4j services (none are part of
  Wave 1).
- Did not audit unchanged v1.0 code for pre-existing issues beyond its interaction
  with the Wave 1 changes.
- Did not fetch or review upstream repository contents; checked only the pin SHAs and
  the drift script output.

## 6. Verdict

VERDICT: CHANGES REQUIRED
