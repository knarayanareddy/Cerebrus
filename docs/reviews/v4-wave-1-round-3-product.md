# V4 Wave 1 — Round 3 Product & Provenance Review

Date: 2027-01-01. Reviewer: fresh independent Product & Provenance critic
(did not implement V4 code or fixes). Scope: local HEAD
`4786246d243f753f7c6269aaa75a51442f902884` (tree
`641d833d7c23ec9e5d5dba2cb24ce6673fef5652`) on branch
`freebuff/186f5358ba4d2835c4843a04` over base `3ae4344a` (clean tree).
Reviewed `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`,
`docs/ARCHITECTURE_V4_ADDENDUM.md`, README/docs truth updates,
`docs/reviews/v4-wave-1-round-{1,2}-*` and fixes, and the three 2027-01-01 ZIP
review dashboards (`/tmp/zips/z1..z3`).

Checks run by this reviewer:
- `python3 -m unittest tests.test_release_artifacts tests.test_pgstore` ->
  `Ran 42 tests in 26.662s`, `OK (skipped=7)`.
- `git diff --name-only 3ae4344a..HEAD` (47 files changed; code and docs).
- Grep checks for the round-2 stale provenance phrases, ownership filenames,
  overclaims, and malformed content in the V4 docs.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Three-ZIP coverage and deduplication | 9/10 | Review A `STR/DEF/IMP`, Review B issues/improvements 1–6 and Review C risks/phases are mapped to 13 V4 items with overlaps merged; Review C risks/phases have explicit traceability. |
| Ordering-conflict resolution | 9/10 | Truth/proof semantics and security foundations precede capability work, data/live verification follows, and the comparative benchmark is last with a clear rationale. |
| Current-file and acceptance-check mapping | 8/10 | Files and acceptance checks are concrete and testable; V4-03/V4-04 caps and pending live CI are kept open. |
| Docs truth and provenance | 9/10 | Round-2 P-1 is fixed: README, RELEASE, EVALUATION, UPSTREAM_MAPPING and PROVENANCE now separate the historical Wave 2 CI snapshot (`ae8faad1`/`1f3d3b64`) from unverified V4 code changes. No production/parity/better-than-four claim remains. |
| Expert panel and review-loop setup | 7/10 | Round-2 P-2 fixes `tools_active.py`, `static_analysis.py` and `taint_analysis.py`, but the same ownership conflict remains for other files actually changed in Wave 1. |
| Round-2 fix honesty and record quality | 8/10 | Fix record discloses the open rootless/container/Linux CI cap and round-2 Product lows are fixed; however the record file ends with stray malformed lines. |
| Delivered change-set honesty | 8/10 | No production/parity claim; V4-02/V4-03/V4-04 status is honest and Wave 1 stays open. |

## 2. Findings

### V4R3-P-1 — Medium — V4 expert ownership tables still omit Wave 1 writers for several files changed in the V4 diff

- **Where:** `docs/EXPERTS_V4.md:38`, `docs/EXPERTS_V4.md:41`,
  `docs/EXPERTS_V4.md:43`, and `docs/EXPERTS_V4.md:47-55`;
  `git diff --name-only 3ae4344a..HEAD`.
- **Evidence:** The panel states one-writer-per-file ownership
  (`docs/EXPERTS_V4.md:18-30`), but the actual V4 Wave 1 diff changed files
  whose listed owners are later-wave experts, with no Wave 1 handoff rows:
  - `aegis/report.py` and `aegis/retest.py` are owned by **Delivery & Adoption**
    (`docs/EXPERTS_V4.md:41`, V4-12), yet the V4-02 change edited both in Wave 1
    (the V4-02 contract changes report/SARIF and retest behavior).
  - `aegis/remediation.py` is owned by **Tooling & Autofix**
    (`docs/EXPERTS_V4.md:38`, V4-07/V4-11), yet the V4-03 parser-isolation fix
    edited it in Wave 1 to use the sandboxed scanner.
  - `benchmarks/run_benchmark.py` and `benchmarks/cases/local_lab.json` are
    owned by **Evaluation** (`docs/EXPERTS_V4.md:43`, V4-13), yet the V4-02
    contract fix edited both in Wave 1 (validated thresholds 5/0).
  The §2a handoff table (`docs/EXPERTS_V4.md:47-55`) lists `aegis/tools_active.py`,
  `static_analysis.py`, `taint_analysis.py`, `worker.py`, `cli.py`, etc., but
  has no rows for these five files.
- **Why it matters:** This is the same safety defect as round-2 P-2 on the
  files that were missed. The one-writer rule cannot be enforced if files
  changed by a Wave 1 expert are still assigned only to a later-wave expert
  without an explicit handoff. A later expert could overwrite the new
  verification/remediation behavior believing it owns the file.
- **Required fix:** Add explicit §2a handoff rows and clarify the §2 rows so
  each file has one Wave 1 writer and later-wave handoff only via orchestrator:
  `aegis/report.py`, `aegis/retest.py` (Wave 1 Verification Semantics for the
  V4-02 contract; Delivery & Adoption only after handoff), `aegis/remediation.py`
  (Wave 1 Runtime & Crypto for the V4-03 sandbox hook; Tooling & Autofix only
  after handoff), and `benchmarks/run_benchmark.py`,
  `benchmarks/cases/local_lab.json` (Wave 1 Verification Semantics for the
  V4-02 thresholds; Evaluation only after handoff). Keep row wording consistent
  with `docs/ROADMAP_V4.md` V4-02/V4-03/V4-12/V4-13.
- **Acceptance check:** `grep -n "remediation.py\|report.py\|retest.py\|run_benchmark.py\|local_lab.json" docs/EXPERTS_V4.md`
  shows each file in an owner row and a §2a handoff row; no file changed in
  `git diff --name-only 3ae4344a..HEAD` is absent from an owner or handoff row.

### V4R3-P-2 — Low — Round-2 fix record ends with malformed stray lines

- **Where:** `docs/reviews/v4-wave-1-round-2-fixes.md:78-79`.
- **Evidence:** `tail -12 docs/reviews/v4-wave-1-round-2-fixes.md` ends with
  two stray DSML tool-call residue lines after the final "not verified here"
  paragraph.
- **Why it matters:** A tracked formal review record contains tool-call residue
  that makes the record look malformed and breaks the clean record shape.
- **Required fix (optional Low):** Remove the two stray lines so the file ends
  after the "not verified here" paragraph; re-check with `tail`.
- **Acceptance check:** `tail -5 docs/reviews/v4-wave-1-round-2-fixes.md` ends
  with normal prose and has no stray tool-call residue lines.

## 3. What was NOT verified

- Full Python suite on HEAD `4786246d`: not rerun by this reviewer. Reported
  targeted run was 250 tests OK (8 skipped); the reviewer ran
  `tests.test_release_artifacts` + `tests.test_pgstore` (42 tests OK, 7 skipped).
- Live PostgreSQL fresh-schema test, native `cryptography` runtime, real
  Docker/Compose/Kind/K8s, rootless Podman/gVisor/AppArmor/SELinux, and external
  targets.
- V4 code CI/Security run: none exists for local HEAD `4786246d`; only the
  historical Wave 2 snapshot CI/Security runs are recorded.
- The three ZIP dashboards were checked for coverage/mapping and I did not
  execute the four reference projects or any benchmark.

## 4. Verdict

CHANGES REQUIRED
