# V3 Wave 2 — Round 4 Findings Fix Record

Date: 2027-01-01. Scope: fresh round-4 reviews on pushed Wave 2 head
`429d044e234ff31ccbf6ff33905bc0231348c97a` on `freebuff/production-roadmap`
(tree `d735512e71b35548dbe7efe4ab40a0896d6a5351`, equal to local `e53ea7e2`
over base `9e82b147`):

- `docs/reviews/v3-wave-2-round-4-security.md` — `NO FURTHER REQUIRED CHANGES`
- `docs/reviews/v3-wave-2-round-4-assurance.md` — `NO FURTHER REQUIRED CHANGES`
- `docs/reviews/v3-wave-2-round-4-product.md` — `CHANGES REQUIRED` (PR2R4-1)

**Update 2027-01-01:** this round-4 fix was pushed as head
`1f3d3b64d0816b464a7d07e2af187754230029bf` (tree
`ae8faad109d5a8b0498fc3efef51c73c5ae82c6a`, equal to local
`b4b80d180326ea4a19a19db4cb9f44c15faceffb`); CI run `53143927342` passed all
11 jobs and Security run `53143927358` passed all 4 jobs on that head. Earlier
head `429d044e` runs `53142113525`/`53142113545` remain historical evidence.
Round-5 Product critic then ran on `1f3d3b64` and returned `CHANGES REQUIRED`
(PR2R5-1 provenance update; see `docs/reviews/v3-wave-2-round-5-fixes.md`).

## Fixes applied

- **PR2R4-1 (Medium) stale pushed-head, CI/Security and job-count provenance:**
  updated `README.md`, `docs/ROADMAP_V3.md` (V3-03 current-state line and §5
  Wave 2 block), `docs/EXPERTS_V3.md` §5 Wave 2 row, and the round-1, round-2
  and round-3 fix records to record pushed head `429d044e` (tree `d735512e`,
  local `e53ea7e2`), CI run `53142113525` passed with **11 jobs**, Security run
  `53142113545` passed, full local Python suite on `0276f1c9` = 1203 tests OK
  (15 skipped), and the round-3 verdicts (Security and Correctness & Assurance
  `NO FURTHER REQUIRED CHANGES`; Product `CHANGES REQUIRED`, PR2R3-1 fixed).
  Corrected the CI job count from "12 jobs" to "11 jobs" in the Wave 2
  provenance text and historical fix records; `.github/workflows/ci.yml`
  defines 11 jobs and run `53142113525` lists 11 jobs. The earlier head
  `22186a82` runs `53135901640`/`53135901648` remain recorded as earlier
  evidence. Wave 2 stays PARTIAL/not closed; the round-4 documentation fix
  was pushed as head `1f3d3b64` (CI `53143927342`, Security `53143927358`).
- **PR2R4-2 (Low) erratum note for review headers:** historical round-3 review
  headers that repeated "12 jobs" are unchanged as historical critic records;
  this record is the erratum: the actual CI job count is 11 jobs.

## Checks

- `python3 -m unittest tests.test_release_artifacts` after the documentation
  updates: `Ran 39 tests in 18.223s`, `OK`.
- Round-4 critic focused runs on `429d044e`: Security 241 tests OK (skipped=2);
  Assurance 184 tests OK (skipped=2) plus `tests.test_release_artifacts` 39
  tests OK; Product `tests.test_release_artifacts` 39 tests OK.
- Full local Python suite on `0276f1c9`: `Ran 1203 tests ... OK (skipped=15)`.

## Not verified here

- CI/Security on the round-4 fix: passed on pushed head `1f3d3b64` (CI
  `53143927342` 11 jobs, Security `53143927358` 4 jobs).
- Native `cryptography` paths, Docker/K8s runtime, real tool binaries, browser
  driver container, console live view and live external adapters were not
  verified locally.
- Round-5 Product review ran on `1f3d3b64` and returned `CHANGES REQUIRED`
  (PR2R5-1); a fresh Product re-review after the PR2R5-1 fix has not run; Wave
  2 is not closed.
