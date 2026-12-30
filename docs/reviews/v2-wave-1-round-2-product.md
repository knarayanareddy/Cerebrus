# v2 Wave 1 — Product & Provenance Review, Round 2

Date: 2026-12-29. Reviewer: fresh Product & Provenance Critic (did not write Wave 1 or
the round 1 fixes).
Scope: Wave 1 items V2-01 (claim/provenance/pins/capability matrix), V2-02 (evaluation
contract and smoke runner), V2-05 (truncation visibility and exit status) in
`docs/ROADMAP_V2.md`.
Worktree note: changes are uncommitted on `da94e36c`. Inspected with `git status
--short`, `git diff`, direct reads of untracked docs/benchmarks/scripts/tests, and
commands below. `review-a/` and `review-b/` are external source material, not
deliverables.

## 1. Ratings

| Area | Score | Reason |
|---|---|---|
| Product claim honesty and positioning | 9/10 | README, charter, UPSTREAM_MAPPING, AGENTS.md, CLI help and notices now consistently describe an evidence-first authorized assessment platform and separate default scanner, optional adapters, and roadmap. |
| Provenance and pin accuracy | 8/10 | All four pins were re-observed together with a UTC timestamp (2026-12-29T23:17:26Z), the lock records snapshot semantics, and `scripts/check_pin_drift.py` works (reports drift, never rewrites). ARTEX moved again after the snapshot; the ledger handles this correctly. |
| Capability matrix evidence quality | 9/10 | All 42 path references and all bare `test_*.py` references resolved with `test -e`/`os.path.exists`; the nonexistent `tests/test_egress_scope.py` is replaced by `tests/test_egress.py` and `tests/test_scope.py`. |
| Docs consistency with Wave 1 behavior | 9/10 | README reports 744 tests (matches the fresh run), exit code 6 includes all caps/truncation, outputs list the new manifest/JSON/SARIF fields, precedence `6 > 2` is stated, and `docs/EVALUATION.md` lists the same incomplete causes. |
| Evaluation contract completeness (V2-02) | 9/10 | Contract, schema, separate blind/hinted tracks, subset `tracks_requested`, proof gate, exit rules, fixture containment, and unverified section are complete. `docs/EVALUATION.md` documents the smoke suite accurately; no benchmark or XBOW result is claimed. |
| Onboarding and CI clarity | 8/10 | README links `docs/EVALUATION.md`, `docs/ROADMAP_V2.md`, and `docs/EXPERTS_V2.md`; benchmark smoke command works locally (~2 s). CI step not run on GitHub here. |
| Stale wording and link hygiene | 9/10 | No `red-team tool`, `remain UNPINNED`, `review-a/`, `review-b/`, or old ARTEX `300ca2ac` in current docs/help. Local Markdown links resolve. |

## 2. Round 1 findings — re-check

- PROD-W1-01 (High, ARTEX pin) — **Fixed.** Pin table, lock, provenance and all matrix
  rows use the 23:17:26Z snapshot (`8afbb505`); snapshot wording and drift script added.
- PROD-W1-02 (Medium, missing test file) — **Fixed.** All matrix paths exist.
- PROD-W1-03 (Medium, stale count and G10) — **Fixed.** Full run: `Ran 744 tests in
  117.638s`, `OK (skipped=9)`, matching README. Charter G10 now names the smoke
  contract and keeps the absence of a public corpus/comparative results/chaos harness.
- PROD-W1-04 (Medium, exit code 6 and outputs) — **Fixed.** README exit-code row 6,
  run outputs, and `docs/EVALUATION.md` §5 match the code and tests.
- PROD-W1-05 (Medium, stale governance wording) — **Fixed.** Grep over README,
  AGENTS.md, THIRD_PARTY_NOTICES.md, charter, mapping, provenance, LICENSE_DECISION,
  CLI help returns no matches.
- PROD-W1-06 (Low, untracked review paths) — **Fixed.** Docs describe the two external
  attachments dated 2026-12-29; no local `review-a/`/`review-b/` references remain in
  current docs.

## 3. Proven findings

None (no Blocker, High, or Medium issue found).

## 4. Optional notes (not required)

- OPT-PROD2-01 — Upstream drift observed: at re-check time ARTEX `main`/`HEAD` is
  `532bf703a430c2878239a021ee66ca1a8574c8bc`, not the pinned `8afbb505`. This is
  expected for a moving branch: `python3 scripts/check_pin_drift.py` exits 1 with
  `ARTEX=DRIFT` and leaves the lock unchanged, and the lock/mapping state the pin is a
  timestamped snapshot. Re-pin deliberately with a new UTC timestamp when the compared
  claims are re-verified against a newer commit.
- OPT-PROD2-02 — `docs/UPSTREAM_MAPPING.md` "Deferred or unverified in v1.0" still
  lists "Benchmark/evaluation corpus (`docs/EVALUATION.md`, V2-02)" without saying a
  deterministic smoke contract now exists. It is not wrong (no full corpus exists), but
  a short "deterministic smoke contract only" note would avoid ambiguity.
- OPT-PROD2-03 — `tests/test_pin_drift.py` prints drift tables to stdout during the
  unittest run (cosmetic).
- OPT-PROD2-04 — README says the test count "includes Wave 1 and fix-round tests"; this
  wording will age after later waves. Refresh the count at each release.

## 5. Not verified

- Did not run the GitHub Actions workflow, Go control plane tests, console
  typecheck/test/build, PostgreSQL/pgvector tests, Docker/Kubernetes, Playwright, or
  live LLM/GitHub/Neo4j services.
- Did not fetch or read the upstream repositories; only compared `git ls-remote`
  `refs/heads/main`/`HEAD` SHAs with the lock.
- Did not independently audit the code behavior behind V2-05 or the benchmark proof
  gate (covered by the Security and Assurance critics).
- Did not verify Markdown links in historical review records or all ADRs.

## 6. Verdict

VERDICT: NO FURTHER REQUIRED CHANGES
