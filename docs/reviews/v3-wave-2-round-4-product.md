# V3 Wave 2 — Round 4 Product, Provenance & Verification Review

Date: 2027-01-01. Reviewer: fresh independent product/provenance/verification
critic. Scope: exact pushed Wave 2 head
`429d044e234ff31ccbf6ff33905bc0231348c97a` on `freebuff/production-roadmap`
(tree `d735512e71b35548dbe7efe4ab40a0896d6a5351`, equal to local HEAD
`e53ea7e2e265c2b8dbe058ac6da14416eace8e6e` over base `9e82b147`; items V3-03,
V3-04, V3-05, V3-06 of `docs/ROADMAP_V3.md`). The reviewer did not implement
Wave 2 or the prior fixes. Reported facts: CI run `53142113525` and Security
run `53142113545` passed on pushed head `429d044e`; the full local Python
suite on prior fixed commit `0276f1c9` ran 1203 tests OK (skipped=15);
intermediate head `08aa0aeb` failed the Trivy image scan with
`cryptography==44.0.0`, and the images pin `51.0.1`.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Claim vs implementation | 8/10 | README proof-boundary, proof-class and capability claims match the fixed Wave 2 code; roadmap "Current state" bullets were corrected in `e53ea7e2`. |
| Capability matrix and caps | 8/10 | README, OPERATIONS and V3 item status blocks keep Wave 2 partial/capped and list the unverified paths honestly. |
| Pinned upstream sources / supply chain | 8/10 | Worker, proxy, CI and `security/audit-requirements.txt` pin `cryptography==51.0.1`; Semgrep registry config and local draft rule pack are labeled unpinned/unwired. |
| Docs/release and operator onboarding | 8/10 | `docs/OPERATIONS.md` documents Wave 2 variables, CA trust-store import, encryption compatibility boundary and Semgrep provenance. |
| Deployment, CI and provenance evidence | 5/10 | Public provenance records still name only pushed head `22186a82`, say round-2/round-3 fixes are local/unpushed, omit CI `53142113525` and Security `53142113545` for the actual pushed head `429d044e`, and overstate the CI job count as 12 when `.github/workflows/ci.yml` defines 11 jobs (PR2R4-1). |
| Honest boundary (no production-ready overclaim) | 8/10 | No production-ready, parity or best-of-four claim; local VM caps remain explicit. |

## 2. Findings

### PR2R4-1 — Medium — Pushed head, CI/Security evidence and fix status are stale or wrong in public provenance records

- **Where:** `README.md:17`, `README.md:31`, `README.md:35`;
  `docs/ROADMAP_V3.md:183`, `docs/ROADMAP_V3.md:599-613`;
  `docs/EXPERTS_V3.md:107`; `docs/reviews/v3-wave-2-round-3-fixes.md:30-31,54,57`;
  compare actual pushed head `429d044e234ff31ccbf6ff33905bc0231348c97a` (tree
  `d735512e71b35548dbe7efe4ab40a0896d6a5351`).
- **Evidence (commands and current text):**
  - `git ls-remote origin refs/heads/freebuff/production-roadmap` and the
    branch API return head `429d044e234ff31ccbf6ff33905bc0231348c97a`, tree
    `d735512e71b35548dbe7efe4ab40a0896d6a5351` (equal to local `e53ea7e2`).
  - `README.md:17` says "Round-1 and round-2 ... all returned `CHANGES
    REQUIRED`; High/Medium findings are fixed (round-2 fixes are local after
    the pushed head and not yet pushed or CI-run)" and names only
    `22186a82`, CI `53135901640`, Security `53135901648`. It omits round-3
    Security/Assurance `NO FURTHER REQUIRED CHANGES`, round-3 Product
    `CHANGES REQUIRED` (PR2R3-1 fixed), and the actual pushed head
    `429d044e` with CI `53142113525` and Security `53142113545`.
  - `README.md:31` says "Round-2 critic fixes are local after `22186a82` and
    are not yet pushed or CI-run", which is false for head `429d044e`; it also
    says CI `53135901640` passed "all 12 jobs".
  - `README.md:35` says "CI run `53135901640` on pushed head `22186a82`
    passed all 12 jobs (Python, PostgreSQL, Go, race, coverage, fuzz, console,
    Docker images, Compose smoke, Kind smoke, Playwright E2E)". The explicit
    list has 11 entries, and `grep -nE '^  [a-z0-9_-]+:$' .github/workflows/ci.yml`
    shows 11 job keys (python, postgres, go, go-race, go-coverage, fuzz,
    console, images, compose-smoke, kind, e2e); the run `53142113525` job list
    also contains 11 jobs. The same "all 12 jobs" wording appears in
    `docs/ROADMAP_V3.md:602`, `docs/reviews/v3-wave-2-round-1-fixes.md:121`,
    `docs/reviews/v3-wave-2-round-2-fixes.md:12-13`, and the round-3/round-4
    review headers.
  - `docs/ROADMAP_V3.md:599-613` describes Wave 2 as pushed only at
    `22186a82`, cites round-2 fixes as local `0276f1c9`, and says "round-4
    Product re-review is not run"; `docs/EXPERTS_V3.md:107` repeats
    `22186a82` and "round-4 Product re-review not run".
  - `docs/reviews/v3-wave-2-round-3-fixes.md:30-31` says README/trackers "will
    carry the pushed head, CI/Security run IDs and local full-suite result
    after the push and checks complete"; line 54 says CI on `22186a82` passed
    before the round-2/round-3 fixes; line 57 says round-4 re-review has not
    run. The push and checks it awaited have completed: head `429d044e`, CI
    `53142113525`, Security `53142113545`.
  - `docs/ROADMAP_V3.md:183` records CI builds passed on `22186a82` rather
    than the current pushed head `429d044e`.
- **Why it matters:** The repository's public verification and provenance
  record must let an audit reader trace the reviewed tree to the exact pushed
  head and its CI/Security runs. Right now the README and trackers deny that
  the round-2/round-3 fixes are pushed and deny their CI/Security evidence,
  while naming a superseded head. The repeated "12 jobs" count misstates the
  CI run composition (11 jobs), which violates the honest-claims rule. This is
  the same class as round-2 PR2R2-2 and the round-3 Low PR2R3-2 that was left
  for "after the push".
- **Required fix:** Update `README.md` (lines 17, 31, 35 and any other Wave 2
  status text), `docs/ROADMAP_V3.md` (V3-03 current-state line 183 and §5 Wave
  2 block), `docs/EXPERTS_V3.md` §5 Wave 2 row, and the round-3 fix record
  with a dated update note (or a round-4 fix record) to record:
  pushed head `429d044e234ff31ccbf6ff33905bc0231348c97a` (tree
  `d735512e71b35548dbe7efe4ab40a0896d6a5351`, local `e53ea7e2`), CI run
  `53142113525` passed with 11 jobs, Security run `53142113545` passed,
  full local Python suite on `0276f1c9` = 1203 tests OK (15 skipped), and
  round-3 verdicts (Security and Correctness & Assurance
  `NO FURTHER REQUIRED CHANGES`; Product `CHANGES REQUIRED`, PR2R3-1 fixed).
  Replace "all 12 jobs" with "all 11 jobs" in the Wave 2 README/ROADMAP
  provenance text and the historical fix records, or add an explicit erratum
  note. Keep Wave 2 partial/not closed until the round-4 loop closes; do not
  claim production readiness.
- **Acceptance check:** `grep -rn "not yet pushed\|not CI-verified\|all 12
  jobs" README.md docs/ROADMAP_V3.md docs/EXPERTS_V3.md` has no stale Wave 2
  claim (historical records must carry an update/erratum note); README,
  ROADMAP §5 and EXPERTS §5 name pushed head `429d044e`, CI `53142113525`
  (11 jobs) and Security `53142113545`; `python3 -m unittest
  tests.test_release_artifacts` still passes.

### PR2R4-2 — Low — Historical round-1/2 review headers repeat the "12 jobs" count

- **Where:** `docs/reviews/v3-wave-2-round-1-fixes.md:121`,
  `docs/reviews/v3-wave-2-round-2-fixes.md:12-13`, and the round-3
  Assurance record header (`docs/reviews/v3-wave-2-round-3-assurance.md`).
- **Evidence:** CI job keys in `.github/workflows/ci.yml` are 11; the job list
  of run `53142113525` has 11 entries. These review records are historical,
  but repeating an inaccurate count weakens the provenance table.
- **Why it matters:** Minor accuracy issue; the fix record for round 4 can
  add one erratum sentence without rewriting historical verdicts.
- **Required fix (optional/low):** Add an erratum note or correct the count
  when touching historical records; do not change verdicts or findings.
- **Acceptance check:** Any new or edited provenance text uses the actual job
  count (11).

## 3. What was NOT verified

- Live GitHub API/CI logs were not re-fetched by this reviewer; pushed head
  `429d044e`, CI run `53142113525` and Security run `53142113545` are supplied
  facts, cross-checked only against the local tree and workflow job definitions.
- Docker/Compose/Kind/Playwright/PostgreSQL/Go/console jobs were not re-run
  locally for this review; their CI pass on `429d044e` is reported evidence.
- Native `cryptography` paths (production native signing/AEAD and positive
  CONNECT TLS handshake) remain skipped in this VM.
- Real Nuclei/sqlmap/Semgrep/nmap binaries and the Semgrep draft rule pack
  were not executed.
- Browser driver container, console live view, live LLM/GitHub/Neo4j adapters,
  and the release workflow (no runs).
- Full Python suite on `e53ea7e2`/`429d044e` was not rerun by this reviewer;
  the reported 1203-test run was on `0276f1c9`. This reviewer ran
  `python3 -m unittest tests.test_release_artifacts` -> `Ran 39 tests in
  9.565s`, `OK`, and the grep/static checks cited above.
- Wave 2 closure (all three round-4 critics) was not evaluated beyond this
  Product review.

## 4. Verdict

CHANGES REQUIRED
