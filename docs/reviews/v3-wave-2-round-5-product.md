# V3 Wave 2 — Round 5 Product, Provenance & Verification Review

Date: 2027-01-01. Reviewer: fresh independent product/provenance/verification
critic. Scope: exact pushed Wave 2 head
`1f3d3b64d0816b464a7d07e2af187754230029bf` on `freebuff/production-roadmap`
(tree `ae8faad109d5a8b0498fc3efef51c73c5ae82c6a`, equal to local HEAD
`b4b80d180326ea4a19a19db4cb9f44c15faceffb` over base `9e82b147`; items V3-03,
V3-04, V3-05, V3-06 of `docs/ROADMAP_V3.md`). The reviewer did not implement
Wave 2 or prior fixes.

Reported and re-checked facts: the GitHub branch API returns head
`1f3d3b64d0816b464a7d07e2af187754230029bf` and tree
`ae8faad109d5a8b0498fc3efef51c73c5ae82c6a`; CI run `53143927342` passed all
11 jobs and Security run `53143927358` passed all 4 jobs on that head. Earlier
head `429d044e` passed CI `53142113525`/Security `53142113545`; earlier head
`22186a82` passed CI `53135901640`/Security `53135901648`; intermediate head
`08aa0aeb` failed the Trivy image scan with `cryptography==44.0.0` before the
`51.0.1` pin. Full local Python suite on `0276f1c9` ran 1203 tests OK
(skipped=15).

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Claim vs implementation | 7/10 | README proof-boundary and capability claims match the fixed Wave 2 code; the remaining defect is provenance, not a behavior claim. |
| Capability matrix and caps | 8/10 | README, OPERATIONS and V3 item status keep Wave 2 partial/capped and list unverified paths honestly. |
| Pinned upstream sources / supply chain | 8/10 | Worker, proxy, CI and `security/audit-requirements.txt` pin `cryptography==51.0.1`; Semgrep config/rule pack caps remain explicit. |
| Docs/release and operator onboarding | 8/10 | `docs/OPERATIONS.md` documents Wave 2 variables, CA import, encryption compatibility and Semgrep provenance. |
| Deployment, CI and provenance evidence | 5/10 | Public records still call `429d044e` the current pushed head and call the round-4 fix local, while the actual pushed head is `1f3d3b64` with CI `53143927342`/Security `53143927358` passed (PR2R5-1). |
| Honest boundary (no production-ready overclaim) | 8/10 | No production-ready, parity or best-of-four claim; local VM caps remain explicit. |

## 2. Findings

### PR2R5-1 — Medium — Public provenance still names the previous pushed head and calls the now-pushed round-4 fix "local"

- **Where:** `README.md:17`, `README.md:31`, `README.md:35`;
  `docs/ROADMAP_V3.md:183`, `docs/ROADMAP_V3.md:601-616`;
  `docs/EXPERTS_V3.md:107`; `docs/reviews/v3-wave-2-round-4-fixes.md:4-5,
  27, 43`.
- **Evidence (commands and current text):**
  - `git rev-parse HEAD HEAD^{tree}` and the GitHub branch API for
    `freebuff/production-roadmap` return pushed head
    `1f3d3b64d0816b464a7d07e2af187754230029bf`, tree
    `ae8faad109d5a8b0498fc3efef51c73c5ae82c6a` (equal to local `b4b80d18`).
    Branch runs on that head: CI `53143927342` completed `success` with 11
    jobs; Security `53143927358` completed `success` with 4 jobs.
  - `README.md:17` says "Pushed Wave 2 head `429d044e` (tree `d735512e`,
    local `e53ea7e2`) passed CI run `53142113525` ... and Security run
    `53142113545`" and "PR2R4-1 provenance fix is in the local documentation
    tree after `429d044e`". `README.md:31` says "The round-4 documentation
    fix is local after `429d044e`." `README.md:35` cites CI `53142113525`
    on head `429d044e` as the latest pushed-head run.
  - `docs/ROADMAP_V3.md:183` says "passed on current pushed head
    `429d044e`"; `docs/ROADMAP_V3.md:602` says Wave 2 is pushed "as head
    `429d044e` ... CI run `53142113525` ... and Security run `53142113545`
    passed"; line 614 says PR2R4-1 is "fixed in the local documentation tree
    after `429d044e`". `docs/EXPERTS_V3.md:107` repeats head `429d044e`,
    CI `53142113525`/Security `53142113545`, and "PR2R4-1 fixed in the local
    documentation tree after `429d044e`".
  - `docs/reviews/v3-wave-2-round-4-fixes.md:4-5` scopes the record to head
    `429d044e`; line 27 says the round-4 documentation fix "is local after
    `429d044e`"; line 43 says "CI/Security on the local documentation-only
    round-4 fix: not pushed or run."
  - The PR2R4-1 acceptance check in
    `docs/reviews/v3-wave-2-round-4-product.md:93-97` required README,
    ROADMAP §5 and EXPERTS §5 to name the pushed head, CI and Security runs;
    at this pushed head they name the superseded `429d044e` head/runs and deny
    that the round-4 fix and its CI/Security evidence exist, even though
    `1f3d3b64` is the pushed result of that fix and both runs passed.
- **Why it matters:** A provenance record must connect the reviewed tree to
  the exact pushed head and its CI/Security runs. At head `1f3d3b64` the README
  and trackers point an audit reader at the previous head `429d044e`, claim
  the round-4 fix is still local/unpushed, and omit the passing runs
  `53143927342` and `53143927358` for the head actually on the branch. This
  repeats the provenance class of PR2R4-1 one commit later.
- **Required fix:** Update `README.md` (lines 17, 31, 35 and any other Wave 2
  status text), `docs/ROADMAP_V3.md` (V3-03 current-state line 183 and §5
  Wave 2 block), `docs/EXPERTS_V3.md` §5 Wave 2 row, and add a dated update
  note to `docs/reviews/v3-wave-2-round-4-fixes.md` (or the round-5 fix
  record) to record: pushed head
  `1f3d3b64d0816b464a7d07e2af187754230029bf` (tree
  `ae8faad109d5a8b0498fc3efef51c73c5ae82c6a`, local `b4b80d18`), CI run
  `53143927342` passed with 11 jobs, Security run `53143927358` passed with 4
  jobs, full local Python suite on `0276f1c9` = 1203 tests OK (15 skipped),
  round-4 verdicts (Security and Correctness & Assurance `NO FURTHER
  REQUIRED CHANGES`; Product `CHANGES REQUIRED`, PR2R4-1 fixed), and the
  round-5 verdict. Keep the earlier heads/runs as historical evidence, not as
  the current pushed head. Keep Wave 2 partial/not closed until the round-5
  result is recorded; do not claim production readiness.
- **Acceptance check:** `grep -rn "local after\|local documentation\|current
  pushed head" README.md docs/ROADMAP_V3.md docs/EXPERTS_V3.md` has no stale
  claim that the round-4 fix is unpushed, and README/ROADMAP §5/EXPERTS §5
  name pushed head `1f3d3b64`, CI `53143927342` (11 jobs) and Security
  `53143927358`; `python3 -m unittest tests.test_release_artifacts` still
  passes.

## 3. What was NOT verified

- Docker/Compose/Kind/Playwright/PostgreSQL/Go/console jobs were not re-run
  locally; their success on `1f3d3b64` is the reported CI run `53143927342`.
- Native `cryptography` paths (production native signing/AEAD and positive
  CONNECT TLS handshake) remain skipped in this VM.
- Real Nuclei/sqlmap/Semgrep/nmap binaries and the Semgrep draft rule pack
  were not executed.
- Browser driver container, console live view, live LLM/GitHub/Neo4j adapters,
  and the release workflow (no runs).
- Full Python suite on `b4b80d18`/`1f3d3b64` was not rerun by this reviewer;
  the reported 1203-test run was on `0276f1c9`. This reviewer ran
  `python3 -m unittest tests.test_release_artifacts` -> `Ran 39 tests in
  13.347s`, `OK`, and checked the 11 CI job keys in `.github/workflows/ci.yml`
  and the GitHub branch/run API facts above.

## 4. Verdict

CHANGES REQUIRED
