# v2 Wave 1 — Product & Provenance Review, Round 1

Date: 2026-12-29. Reviewer: fresh Product & Provenance Critic (did not write Wave 1).
Scope: Wave 1 items V2-01 (claim/provenance/pins), V2-02 (evaluation contract),
V2-05 (truncation visibility) in `docs/ROADMAP_V2.md`.
Worktree note: changes are uncommitted. Inspected with `git status --short`, `git diff`,
direct reads of untracked `docs/` and `benchmarks/` files, and commands below.
Untracked `review-a/` and `review-b/` are the review source material, not deliverables.

## 1. Ratings

| Area | Score | Reason |
|---|---|---|
| Product claim honesty and positioning | 8/10 | README, charter, and mapping separate default scanner, adapters, and roadmap and state limits plainly; two stale "red-team tool" labels remain. |
| Provenance and pin accuracy | 5/10 | Pins were added, but the ARTEX pin does not match the live main SHA today and two governance files still say pins are UNPINNED. |
| Capability matrix evidence quality | 7/10 | Most rows cite real files/tests or a documented absence, but one cited test file does not exist and the wrong ARTEX SHA is repeated across rows. |
| Docs consistency with Wave 1 behavior | 6/10 | README still reports 702 tests, does not mention caps/truncation in exit code 6 or outputs, and `EVALUATION.md` omits caps from the incomplete definition. |
| Evaluation contract completeness (V2-02) | 8/10 | Contract, schema, separate blind/hinted tracks, outcome classes, proof/cost/seed rules, and limits are present; smoke suite runs and matches the document. |
| Onboarding and CI clarity | 8/10 | CI smoke step added, README links roadmap and experts docs, benchmark runs locally in ~2s; `docs/EVALUATION.md` is not linked from README. |

## 2. Findings

### PROD-W1-01 — High — ARTEX pinned SHA does not match live `main`/`HEAD`
- Where: `docs/pinned-sources.lock:37`, `docs/UPSTREAM_MAPPING.md:21` and rows 64–73,
  `docs/PROVENANCE.md:12`.
- Evidence: the lock and mapping pin ARTEX to
  `300ca2ac42418c4e85380bf8d1c4ce302457a327` with method "git ls-remote HEAD
  refs/heads/main". Re-run on 2026-12-29:
  `git ls-remote https://github.com/BaaRai/ARTEX.git refs/heads/main HEAD` returns
  `2ff8030449b1639a18d164afd7f33fdc5dfbc042` for both. Decepticon (`4a2fe170`),
  PentAGI (`bfe9bf15`), and Strix (`0477eb6d`) match. The ARTEX repo moved, or the
  observation was wrong; either way the recorded pin is stale and the "observed
  2026-12-29" claim is not reproducible.
- Why it matters: V2-01 acceptance requires every comparison row to cite a pinned
  upstream commit. A stale or non-reproducible pin makes the baseline matrix
  unauditable.
- Required fix: re-observe all four pins in one command, update ARTEX in the lock,
  mapping table, matrix rows, and provenance summary. Record the observation time and,
  if moving upstream heads are a concern, pin a tag/commit rather than a moving head.
- Acceptance check: on the recorded date, `git ls-remote <url> refs/heads/main` equals
  the pinned SHA for every source, and `grep -R 300ca2ac` returns nothing if replaced.

### PROD-W1-02 — Medium — Matrix cites a test file that does not exist
- Where: `docs/UPSTREAM_MAPPING.md:65` (row 2).
- Evidence: row 2 lists `tests/test_egress_scope.py`. `ls tests` shows
  `test_egress.py` and `test_scope.py`; there is no `test_egress_scope.py`. All other
  cited test names in the matrix exist (`test_roe.py`, `test_policy.py`,
  `test_crypto.py`, `test_memory.py`, `test_graph.py`, `test_evidence.py`,
  `test_findings.py`, `test_report_baseline.py`).
- Why it matters: the matrix is the concrete-evidence artifact for V2-01. A missing
  path breaks the audit trail for that row.
- Required fix: replace with `tests/test_egress.py` and `tests/test_scope.py` (or the
  correct names). Check all other rows with `test -e`.
- Acceptance check: every path cited in the capability matrix exists, or is explicitly
  labeled as a documented absence.

### PROD-W1-03 — Medium — README verification count is stale; charter G10 says no benchmark exists
- Where: `README.md:25`, `docs/PRODUCT_CHARTER.md:123`.
- Evidence: README says "Tested: 702 Python tests OK (8 PostgreSQL-only tests skipped
  without the test venv)". I ran `python3 -m unittest discover -s tests -t .` on this
  worktree: `Ran 721 tests ... OK (skipped=9)` (133.6s). Wave 1 added 11 benchmark
  tests and 8 truncation tests. Charter G10 still says "no benchmark corpus or chaos
  harness", which is now partly stale: V2-02 added a deterministic smoke contract and
  case file, though no full public corpus or chaos harness exists.
- Why it matters: the README verification table is the first honesty artifact a reader
  checks; a wrong test count undercuts it. The charter should distinguish the new
  smoke contract from a full benchmark.
- Required fix: update README to the current count and skip note (label that the count
  includes Wave 1 tests, and note the benchmark smoke step). Update charter G10 to say
  a deterministic smoke contract exists (`docs/EVALUATION.md`) while no public
  benchmark corpus, comparative results, or chaos harness exist.
- Acceptance check: README count matches a fresh full run; G10 wording matches
  `docs/EVALUATION.md` section 13.

### PROD-W1-04 — Medium — Exit code 6, run outputs, and evaluation incomplete rule omit caps/truncation
- Where: `README.md:215`, `README.md:220-230`, `docs/EVALUATION.md:66`.
- Evidence: README says code `6` is "Incomplete: blocked/unaccounted coverage, blocked
  objective, supervisor termination, or pending approvals" — it does not mention
  source-list cap (200), agent `max_files` (50), source-digest cap (500 files / 20 MB),
  oversized/unreadable/binary skips, or `SOURCE_TREE_TRUNCATED` in remediation. The
  run-output list (`run-manifest.json`, `findings.json`, `findings.sarif`) does not
  mention the new `coverage_accounting` / `truncation_reasons` / `exit_code` /
  `incomplete` fields or SARIF `runs[0].properties`/`invocations`. `docs/EVALUATION.md`
  line 66 defines `EXIT_INCOMPLETE` as "(6: pending approvals, blocked coverage,
  supervisor stop)", missing the new cap/truncation cause. The code and tests do
  implement these fields (`tests/test_truncation_visibility.py` passed in the full
  run).
- Why it matters: V2-05 acceptance requires truncation to be visible in reports and
  exit status. Undocumented behavior is hard for operators to trust or use, and the
  evaluation contract would misclassify a capped scan as incomplete only by accident.
- Required fix: update README exit-code table and outputs list; update
  `docs/EVALUATION.md` section 5 to name caps/truncation as an incomplete cause. Note
  that incomplete takes precedence over findings (`6 > 2`).
- Acceptance check: docs describe the exact precedence and fields asserted by
  `tests/test_truncation_visibility.py`; no README statement contradicts it.

### PROD-W1-05 — Medium — Stale claim and pin wording outside the Truth expert's file list
- Where: `AGENTS.md:3`, `aegis/cli.py:59`, `THIRD_PARTY_NOTICES.md:61`,
  `docs/LICENSE_DECISION.md:49`.
- Evidence: `AGENTS.md:3` says "authorized, evidence-first red-team tool";
  `aegis/cli.py:59` is user-facing `aegis --help` text "AEGIS: authorized,
  evidence-first red-team tool."; `THIRD_PARTY_NOTICES.md:61` says "upstream pins
  remain UNPINNED"; `docs/LICENSE_DECISION.md:49` says pins "remain UNPINNED". These
  contradict the new README/charter wording and the new pinned lock.
- Why it matters: CLI help and governance files still carry the old claim and the
  opposite pin status. The product-positioning change is incomplete.
- Required fix: orchestrator (or file owners) update `AGENTS.md`,
  `THIRD_PARTY_NOTICES.md`, `docs/LICENSE_DECISION.md`, and the CLI description
  (with its test, if any asserts the description) to "authorized, evidence-first
  assessment platform/tool" and to say snapshots are pinned in
  `docs/pinned-sources.lock` with no code imported.
- Acceptance check: `grep -R -n -iE 'red-team tool|remain UNPINNED'` on those files
  returns nothing; `python3 -m aegis --help` uses the updated wording.

### PROD-W1-06 — Low — Provenance and roadmap cite untracked review folders
- Where: `docs/PROVENANCE.md:8`, `docs/UPSTREAM_MAPPING.md:4`,
  `docs/EVALUATION.md:9`, `docs/ROADMAP_V2.md:5-6`.
- Evidence: these docs name `review-a/` and `review-b/` as sources. Both directories
  are untracked working-copy extractions of user ZIP attachments and will not exist in
  a clean checkout of the repository.
- Why it matters: provenance claims should be reproducible by a future reader. A clean
  checkout cannot open those paths.
- Required fix: either state that the two v2 review reports are external attachments
  (`cerebrus-technical-review-and-comparison*.zip`, date 2026-12-29) and cite their
  content, or add sanitized copies under `docs/reviews/source/` (or similar) and link
  them. Do not reference untracked paths as if they were part of the repo.
- Acceptance check: in a clean checkout, every source path named in the docs either
  exists or is explicitly marked as external.

### Optional notes (not required)
- `README.md` does not link `docs/EVALUATION.md` or the benchmark command; adding one
  line in the Tests section would help onboarding.
- README still describes the verification table as single-run "Tested in this VM on
  2026-12-29"; it could note that the benchmark step is a contract smoke test, not an
  effectiveness gate (the evaluation doc already says so).

## 3. What I did NOT verify
- I did not run Go tests, console typecheck/tests/build, PostgreSQL tests, or the
  GitHub Actions workflow. CI step addition was verified only by local benchmark run.
- I did not fetch or review the upstream trees or documents listed in the lock's
  `reviewed` field; I verified only that the four SHAs match `git ls-remote` for the
  current `main`/`HEAD`.
- I did not verify upstream licence texts beyond the lock's stated values.
- I did not run the benchmark's artifact verification independently beyond the run
  summary `validation_errors: []`; the Assurance critic covers that.
- I did not audit the V2-05 code diff in depth; I checked behavior claims against the
  tests and docs only.

## 4. Verdict

VERDICT: CHANGES REQUIRED
