# v2 Wave 1 — Round 1 Security Architecture Review

Date: 2026-12-29
Scope: Wave 1 items V2-01 (truth/pins/capability matrix), V2-02 (evaluation contract and
local smoke runner), V2-05 (truncation visibility and exit status).
Worktree: commit `da94e36c` plus uncommitted Wave 1 changes (`git status --short`).
Reviewer: fresh Security Architecture Critic; did not write the Wave 1 code.

Files inspected: `README.md`, `docs/PRODUCT_CHARTER.md`, `docs/UPSTREAM_MAPPING.md`,
`docs/PROVENANCE.md`, `docs/pinned-sources.lock`, `docs/EVALUATION.md`,
`benchmarks/**`, `.github/workflows/ci.yml`, `aegis/tools.py`, `aegis/agents.py`,
`aegis/runner.py`, `aegis/coverage.py`, `aegis/report.py`, `aegis/cli.py`,
`aegis/remediation.py`, `tests/test_benchmark_schema.py`,
`tests/test_truncation_visibility.py`.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Governance, positioning, provenance | 6/10 | Reframing is honest and the matrix now names files/tests; but the ARTEX pin already differs from live `main` on the same day (SEC-W1-05). |
| Fail-closed truncation and clean-result guarantee | 3/10 | Proven bypass: files under a depth-pruned directory are skipped, `incomplete=false`, and the run exits `0` with a clean report (SEC-W1-01). |
| Evidence and benchmark result integrity | 5/10 | A benchmark case can be reported `pass` even when the evidence bundle or signature is invalid or proof is below `REPRODUCED` (SEC-W1-02). |
| Authorized-use boundary in new tooling | 6/10 | Benchmark fixtures accept arbitrary local `source_root` paths outside the repo/lab (SEC-W1-03). |
| Secrets and result data handling | 7/10 | Result JSON records rule IDs, statuses and paths only; signing key stays in memory; no secret leak found in the result document. |
| CI workflow safety | 8/10 | One added loopback smoke step in the existing `python` job; permissions and pinned actions are unchanged. |
| Test quality for the new behavior | 7/10 | 19 new tests pass; they do not cover depth/symlink caps, invalid proof classification, or fixture path escape. |

## 2. Findings

### SEC-W1-01 — High — Depth-pruned and symlinked source paths are skipped without marking the scan incomplete; a clean exit and clean report are still produced

- Evidence:
  - `aegis/tools.py:169-171` prunes directories at `depth >= MAX_SOURCE_LIST_DEPTH` and
    increments `skipped["max_depth"]`; `aegis/tools.py:176-179` skips symlinked directories
    and files and increments `skipped["symlink"]`. Neither increments `discovered`,
    `eligible`, `unscanned`, nor sets `truncated` (`aegis/tools.py:189-199`).
  - `aegis/agents.py:462-485` copies `max_depth` and `symlink` into the reason check but
    only appends reasons for `too_large`, `unreadable`, and the list cap. `incomplete` is
    `bool(reasons)`.
  - `aegis/agents.py:636-657` (empty-candidates branch): when `source.list` returns no
    files and `reasons` is empty, coverage is `skipped`, not `blocked`, so the runner's
    coverage check does not add an incomplete reason.
  - Reproduction (run from the workspace on 2026-12-29): a repo with one code file at
    `d0/.../d12/hidden.py` (depth 13) and RoE allowing `source.list`, `source.read`,
    `code.scan` produced:
    `exit_code: 0 status: COMPLETED`, `incomplete_reasons: []`,
    `truncation_reasons: []`, `skipped.max_depth: 1`, `incomplete: false`, and the
    report contains `No confirmed findings in this run.`
- Why it matters: V2-05's acceptance check says a repository larger than any cap cannot
  return a clean result. `MAX_SOURCE_LIST_DEPTH = 12` is a cap in the tool manifest
  (`aegis/tools.py:24-26`, `aegis/tools.py:809`). A target repo can hide vulnerable files
  below depth 12, or behind a symlinked directory, and the scan reports a clean exit `0`
  and a clean report. Operators and CI gates will read that as "no findings".
- Required fix:
  - Treat any non-zero `skipped["max_depth"]`, and skipped symlinked directories/files,
    as skipped/unscanned scope that sets `reasons` and `incomplete=true` (and include
    them in `unscanned` or a clear unsupported count). Count the pruned branch as
    unscanned (at minimum the entry, and report that the subtree was not walked).
  - In the empty-candidates path and the normal path, make `incomplete` cover all skip
    classes: `cap`, `too_large`, `unreadable`, `max_depth`, `symlink`, `binary`,
    `over_size_cap`, `failed`.
  - Update `aegis/report.py` wording and table to show these as unscanned scope.
  - Add tests in `tests/test_truncation_visibility.py`: (a) code file at depth 13 must
    yield `EXIT_INCOMPLETE`, a truncation reason, and no "clean" sentence;
    (b) repo with a symlinked code directory/file must not yield `EXIT_CLEAN` and must
    report the skipped count; (c) an empty eligible set with a skipped cap is not
    `skipped` coverage that looks clean.
- Acceptance check: the depth-13 and symlink fixtures above return `EXIT_INCOMPLETE`
  with non-empty `truncation_reasons` and `manifest.coverage_accounting[*].incomplete`
  true; `findings.json.incomplete` true; report says the run is incomplete.

### SEC-W1-02 — Medium — Benchmark classification ignores proof validity and proof level, so a case can be `pass` with an invalid or missing evidence signature

- Evidence:
  - `benchmarks/run_benchmark.py:142-190` `classify_case()` takes only `expected`,
    observed rules, confirmed count, scan status, exit code, and incomplete reasons. It
    has no proof input.
  - `benchmarks/run_benchmark.py:520-543` verifies the bundle into `proof`, then calls
    `classify_case(...)` at line 536 without passing `proof`. A missing bundle, a
    `valid: false` verification, `signature_valid: false`, or proof levels below
    `REPRODUCED` therefore still produce `outcome: "pass"` if rules and status match.
  - `docs/EVALUATION.md` §6 requires a confirmed finding to be `VALIDATED` or later
    with `proof_level >= REPRODUCED`, and says smoke cases must show a present bundle,
    `valid: true`, and `signature_valid: true`. The runner does not enforce this in its
    classification or summary.
  - The tests (`tests/test_benchmark_schema.py`) assert proof validity for the current
    fixture, but there is no test for an invalid bundle or low proof level.
- Why it matters: The benchmark contract is meant to make evidence claims hard to
  inflate. As written, a schema-valid result can show `passed: 2` next to invalid proof
  artifacts, or proof at `OBSERVED`, and CI's smoke step (`run_benchmark.py`) still
  exits `0` because it only checks schema validity. That undercuts the
  evidence-before-severity rule and lets a later regression in evidence signing stay
  green.
- Required fix:
  - Pass proof fields (or a `proof_ok` result) into `classify_case`: a supported case
    may be `pass` only when the bundle is present, `valid`, `signature_valid`, every
    confirmed finding has `proof_level >= REPRODUCED`, and `min_proof_level` is not
    `None`. Otherwise add a distinct outcome/classification (for example
    `incomplete` with reason `proof_invalid` or `proof_below_reproduced`, or a
    `proof_failed` flag that blocks `pass`).
  - Also include `proof` failures in `summary.not_complete_cases` or a dedicated count,
    never in `passed` or `clean_negatives`.
  - Add tests: tampered bundle -> not `pass`; missing bundle -> not `pass`; confirmed
    finding with `OBSERVED` proof -> not `pass`.
  - Optionally make `run_benchmark.py` exit non-zero when any supported case is `fail`,
    `incomplete`, or `error` (currently exit is tied only to schema validation). If
    that is left to unit tests, state it clearly in `docs/EVALUATION.md`.
- Acceptance check: `classify_case` tests cover invalid/missing proof and low proof
  level; none of those outcomes count as `pass`, `complete_cases`, or `clean_negatives`.

### SEC-W1-03 — Medium — Benchmark case files can point `source_root` anywhere on the host; the runner's "local lab only" claim is not enforced

- Evidence:
  - `benchmarks/run_benchmark.py:438` computes `source_root = ROOT / fixture["source_root"]`
    from the case file. In Python, `Path("/repo") / "/etc"` resolves to `/etc`, and
    `../..` escapes the repo. There is no `resolve()` containment check against `ROOT`,
    `ROOT/labs`, or an allowlist.
  - `benchmarks/run_benchmark.py` `load_cases()` validates that fixtures have an `id`
    and `authorized is True`, but `authorized` is a self-declared field in the same
    untrusted case file; it proves nothing about scope.
  - `run_cases()` starts the loopback server itself, so the runner cannot be pointed at
    an external URL. But it can be made to read/scan arbitrary local directories and
    write findings, report and evidence artifacts under `--out`.
  - `docs/EVALUATION.md` §2/§3 says the smoke suite is the local `labs/vulnerable_app`
    fixture only and `AGENTS.md` rule 1 limits tests/examples to the local lab.
- Why it matters: A modified case file (for example from a pull request or a copied
  command) turns the evaluation runner into an arbitrary local file scanner. The
  evidence bundle and report artifacts keep redacted content from those local files,
  and the result JSON records paths and rule IDs. The CI job runs on PR code anyway,
  but the script is also an operator-facing command. The claim "one local lab fixture
  only" must be enforced by code, not by convention.
- Required fix:
  - Resolve `(ROOT / fixture["source_root"]).resolve()` and require it to stay inside
    `ROOT.resolve()` -- preferably inside `ROOT/labs` or a declared fixture allowlist
    (with an explicit event for intentionally added fixtures). Reject absolute paths,
    `..` escapes, and symlink escapes (`path.is_symlink()` or `resolve()` outside root).
  - Validate fixture `source_asset` and `kind`; do not rely on the `authorized` boolean
    alone. Keep the loopback server binding to `127.0.0.1` with an ephemeral port (this
    is already done).
  - Add tests: case file with `source_root: "/etc"`, `"../../"`, or a symlink pointing
    outside the repo must fail `load_cases`/`run_suite` before any scan starts.
- Acceptance check: the escape tests fail closed with a clear error; the default case
  file still passes.

### SEC-W1-04 — Low — `--out` cleanup recursively deletes a sibling directory without a safety guard

- Evidence: `benchmarks/run_benchmark.py:611` calls
  `shutil.rmtree(artifacts_root)` where
  `artifacts_root = out_path.parent / (out_path.stem + "-artifacts")`. `--out` is
  operator input and is resolved with no restriction. For example,
  `--out docs/result.json` would delete an existing `docs/result-artifacts/` directory.
- Why it matters: Accidental or mistaken cleanup of a non-temporary directory. There is
  no path-traversal from untrusted input (the operator supplies `--out`), so this is
  low, but the destructive action should be explicit and bounded.
- Required fix: create the artifacts directory with `tempfile.mkdtemp(prefix=...)` or
  only delete a directory the runner created and marked (for example a marker file or
  an exact expected name under a temp base). Refuse to remove a directory that exists
  without the runner marker, or delete only known artifact files.
- Acceptance check: test that a pre-existing unrelated `*-artifacts` directory is not
  removed; smoke run still writes artifacts.

### SEC-W1-05 — Low — Upstream baseline drift: ARTEX pin no longer matches live `main` on the same day

- Evidence: `docs/pinned-sources.lock:34-43` pins ARTEX at
  `300ca2ac42418c4e85380bf8d1c4ce302457a327` with method "git ls-remote HEAD
  refs/heads/main (both returned this SHA)" observed 2026-12-29.
  On re-check from this workspace on 2026-12-29, `git ls-remote
  https://github.com/BaaRai/ARTEX.git HEAD refs/heads/main` returned
  `2ff8030449b1639a18d164afd7f33fdc5dfbc042` for both refs. Both commits return HTTP
  200 on github.com, so the pinned SHA is a real commit, not a fabricated one; the
  upstream branch moved (or the observation used a slightly earlier state). The other
  three pins matched live refs when re-checked (Decepticon `4a2fe170`, PentAGI
  `bfe9bf15`, Strix `0477eb6d`).
- Why it matters: Governance evidence should be reproducible. A SHA pin without an
  exact UTC timestamp and a re-verification rule is ambiguous when `main` moves within
  hours. The comparison table repeatedly cites `300ca2ac`, while a reader who runs
  `git ls-remote` today sees a different SHA. The pin is still a valid snapshot; the
  risk is trust in the ledger and matrix.
- Required fix: record the exact observation timestamp (UTC) and ideally an immutable
  tag or commit URL per source; add a small check script/CI job that reports drift
  without silently rewriting the pin; when the matrix is regenerated for a release,
  either keep the pinned snapshot and say so explicitly or re-pin with a new timestamp
  and re-verify the compared claims against that commit.
- Acceptance check: pins match or the ledger states the observation time and snapshot
  status; a documented drift check exists.

## 3. Optional notes (not required to close Wave 1)

- `aegis/agents.py:284-286` swallows all exceptions from `record_scan_accounting`
  (`except Exception: pass`) with a comment that the runner's coverage check surfaces
  the error. In practice the `blocked` coverage entry usually does surface it, but no
  failure-injection test proves that, and the `source.list` accounting entry can be lost
  silently if the coverage write path also fails. A test that injects a store write
  failure and verifies the run still ends incomplete would harden this.
- `aegis/tools.py:154-190` now walks the entire source tree to compute exact
  discovered/eligible counts, removing the old 4,000-entry stop. That is exact by
  design but adds unbounded local I/O on very large repositories; consider an operator
  budget or documented timeout in a later item.
- The CI smoke step runs `benchmarks/run_benchmark.py` after the full test suite. It
  only adds one loopback step in the existing `python` job; I found no new
  permission, secret, or unpinned action introduced in `.github/workflows/ci.yml`.
- Result JSON contains rule IDs, statuses, paths and hints only; I found no raw secret
  or key material in the produced `/tmp/aegis-benchmark.json`. The artifact directories
  under `--out` still contain the run's evidence and reports, same as any normal scan
  output directory; keep them in a private or temporary location.

## 4. Not verified

- Did not run the full Python suite (`721` tests per the implementer report); ran the
  19 new tests in `tests.test_truncation_visibility` and
  `tests.test_benchmark_schema` (all OK).
- Did not run the GitHub Actions workflow; only inspected the diff.
- Did not test live PostgreSQL, Go control plane, console, Docker, Kubernetes, browser
  driver, or LLM/GitHub/Neo4j services (none are part of Wave 1).
- Did not audit unchanged v1.0 code for pre-existing issues beyond its interaction with
  the Wave 1 changes.
- Upstream `git ls-remote` results are time-dependent; the ARTEX drift observation is a
  snapshot from this review run.

## 5. Verdict

VERDICT: CHANGES REQUIRED
