# V3 Wave 2 — Round 5 Product, Provenance & Verification Review (Rerun)

Date: 2027-01-01. Reviewer: fresh independent product/provenance/verification
critic. Scope: exact pushed Wave 2 head
`bfa15d9fc38010e0376fd98864a9f1c64927a22b` on `freebuff/production-roadmap`
(tree `3ede3e894fcfd3fe182440f167e7e4bd100b3981`, equal to local HEAD
`3ae4344a14ea38024f33883cc1947a83ab6d2419` over base `9e82b147`; items V3-03,
V3-04, V3-05, V3-06 of `docs/ROADMAP_V3.md`). The reviewer did not implement
Wave 2 or prior fixes.

Re-checked facts: the GitHub branch API returns head
`bfa15d9fc38010e0376fd98864a9f1c64927a22b` and tree
`3ede3e894fcfd3fe182440f167e7e4bd100b3981`, matching local HEAD and tree; no
`apply-wave2` or `v3patch` file is present in the pushed tree. CI run
`53146560783` passed all 11 jobs and Security run `53146560810` passed all 4
jobs on that head. The diff `1f3d3b64..bfa15d9f` changes only six documentation
files (`README.md`, `docs/ROADMAP_V3.md`, `docs/EXPERTS_V3.md`,
`docs/reviews/v3-wave-2-round-4-fixes.md`,
`docs/reviews/v3-wave-2-round-5-fixes.md`,
`docs/reviews/v3-wave-2-round-5-product.md`). Earlier verified Wave 2 code
snapshot: tree `ae8faad1` at head `1f3d3b64`, CI `53143927342` (11 jobs) and
Security `53143927358` (4 jobs) passed; earlier head `429d044e` passed CI
`53142113525`/Security `53142113545`; earlier `22186a82` passed CI
`53135901640`/Security `53135901648`; intermediate `08aa0aeb` failed Trivy with
`cryptography==44.0.0` before the `51.0.1` pin. Full local Python suite on
`0276f1c9`: 1203 tests OK (15 skipped).

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Claim vs implementation | 8/10 | Wave 2 code claims and caps are unchanged from the verified tree; the only new content is provenance wording and review records. |
| Capability matrix and caps | 8/10 | README, OPERATIONS and V3 status keep Wave 2 PARTIAL/capped and list unverified paths honestly. |
| Pinned upstream sources / supply chain | 8/10 | Worker, proxy, CI and audit requirements pin `cryptography==51.0.1`; Semgrep caps remain explicit. |
| Docs/release and operator onboarding | 8/10 | `docs/OPERATIONS.md` and provenance records remain consistent; no stale "local after", "local tree", "not yet pushed" or "current pushed head" wording remains. |
| Deployment, CI and provenance evidence | 9/10 | Remote head/tree match local, temp workflow is gone, CI `53146560783` and Security `53146560810` passed, and docs now name the verified code snapshot plus branch history for the moving docs-only head. |
| Honest boundary (no production-ready overclaim) | 8/10 | No production-ready or parity overclaim; Wave 2 remains explicitly not closed. |

## 2. Findings

### PR2R5-2 — Low — Pushed docs-only head `bfa15d9f` and its own run IDs are intentionally not named in the docs

- **Where:** `README.md:17`, `README.md:31`, `README.md:35`,
  `docs/ROADMAP_V3.md:601-624`, `docs/EXPERTS_V3.md:107`,
  `docs/reviews/v3-wave-2-round-5-fixes.md:19-34`.
- **Evidence:** `grep -rn "bfa15d9f\|53146560783\|53146560810"` finds no match
  in the pushed docs; they state that later docs-only commits change only docs
  files, keep Wave 2 code files unchanged, and direct the reader to
  `git ls-remote origin refs/heads/freebuff/production-roadmap` and branch
  Actions history for the current head and runs. GitHub API re-check confirms
  head `bfa15d9f`, CI `53146560783` (11 jobs) and Security `53146560810`
  (4 jobs) all passed.
- **Why it matters:** A reader must make one branch-history lookup to connect
  the latest docs-only head to its run IDs. This is the intended trade-off so
  the next docs-only push does not make the provenance stale; it is not a
  misleading claim or a behavior defect.
- **Required fix:** None required. Optional follow-up: keep using the verified
  code snapshot plus branch-history pointer, never a hard-coded "current" head.
- **Acceptance check:** At the next docs-only push, the same docs still name
  verified tree `ae8faad1`/head `1f3d3b64` and contain no stale "current pushed
  head" or "not yet pushed" claim.

No High or Medium findings were found. PR2R5-1 is closed: the wording is
accurate and stable for docs-only pushes, it does not claim the git tree stays
`ae8faad1` after docs change, and it points to branch history for the moving
head and its runs.

## 3. What was NOT verified

- Docker/Compose/Kind/Playwright/PostgreSQL/Go/console jobs were not re-run
  locally; their success on `bfa15d9f` is CI run `53146560783`.
- Native `cryptography` paths (production native signing/AEAD and positive
  CONNECT TLS handshake) remain skipped in this VM.
- Real Nuclei/sqlmap/Semgrep/nmap binaries and the Semgrep draft rule pack were
  not executed.
- Browser driver container, console live view, live LLM/GitHub/Neo4j adapters,
  and the release workflow (no runs).
- Full Python suite on `bfa15d9f`/`3ae4344a` was not rerun by this reviewer;
  the reported 1203-test run was on `0276f1c9`. This reviewer ran
  `python3 -m unittest tests.test_release_artifacts` -> `Ran 39 tests in
  19.969s`, `OK`, and checked the GitHub branch/tree/run API facts above.
- This rerun review file is local after pushed head `bfa15d9f` and is not in
  the pushed tree.

## 4. Verdict

NO FURTHER REQUIRED CHANGES
