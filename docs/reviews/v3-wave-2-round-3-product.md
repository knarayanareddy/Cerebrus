# V3 Wave 2 — Round 3 Product, Provenance & Verification Review

Date: 2027-01-01. Reviewer: fresh independent product/provenance/verification
critic. Scope: exact fixed local Wave 2 tree at commit
`0276f1c91e84e46fbd90a45e1910558653bfe4a6` on branch
`freebuff/186f5358ba4d2835c4843a04` (local fix commit after pushed head
`22186a82fcf01563c26262cf0fbb716a2e91fcac`, tree `4ac4c6163695cc31a0a930955f455741c6061f11`,
over base `9e82b147`; items V3-03, V3-04, V3-05, V3-06 of
`docs/ROADMAP_V3.md`). The reviewer did not implement Wave 2 or the prior
fixes. Reported facts: CI run `53135901640` (all 12 jobs) and Security run
`53135901648` passed on pushed head `22186a82`; intermediate head `08aa0aeb`
failed the Trivy image scan with `cryptography==44.0.0` before the `51.0.1`
pin; full local Python suite on `0276f1c9` ran 1203 tests OK (skipped=15).

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Claim vs implementation | 7/10 | README now describes all three impact paths and the measured-pin controls accurately, but `docs/ROADMAP_V3.md` still keeps present-tense "Current state" bullets that contradict the Wave 2 implementation recorded directly above them (PR2R3-1). |
| Capability matrix and caps | 8/10 | README, OPERATIONS and V3 item "Wave 2 status" blocks keep Wave 2 partial/capped and list the unverified paths honestly. |
| Pinned upstream sources / supply chain | 8/10 | Worker, proxy, CI and `security/audit-requirements.txt` all pin `cryptography==51.0.1`; Semgrep registry config and local draft rule pack are labeled unpinned/unwired. |
| Docs/release and operator onboarding | 8/10 | `docs/OPERATIONS.md` documents the Wave 2 variables, CA trust-store flow, encryption compatibility cap and Semgrep provenance; `deploy/docker/tools/README.md` has the honest status. |
| Deployment, CI and provenance evidence | 7/10 | `22186a82` CI/Security evidence is recorded across README, ROADMAP, EXPERTS and the round-1 fix record; the fixed local commit `0276f1c9` and its 1203-test full run appear only in the round-2 fix record, not in README or the trackers (PR2R3-2 Low). |
| Honest boundary (no production-ready overclaim) | 8/10 | No production-ready, parity or best-of-four claim; local VM caps and image/native-crypto limits remain explicit. |

## 2. Findings

### PR2R3-1 — Medium — Roadmap "Current state" bullets still state pre-Wave-2 behavior as present tense and contradict the Wave 2 status above them

- **Where:** `docs/ROADMAP_V3.md:178-183` (V3-03), `docs/ROADMAP_V3.md:222-226`
  (V3-04), `docs/ROADMAP_V3.md:265-268` (V3-05), `docs/ROADMAP_V3.md:306-308`
  (V3-06); compare Wave 2 status at `docs/ROADMAP_V3.md:170-176`, `214-221`,
  `255-264`, `297-305`.
- **Evidence:**
  - `docs/ROADMAP_V3.md:178-180`: "`aegis/sandbox.py` exposes seccomp and
    rootless/gVisor helpers but shipped callers do not enable them" while the
    V3-03 status says the worker image sets production crypto and sandbox
    modes.
  - `docs/ROADMAP_V3.md:222-223`: "`aegis/proxy.py` is a loopback recording
    forward proxy that explicitly refuses `CONNECT`
    (`PROXY_CONNECT_UNSUPPORTED`)" while line 214 says `CONNECT` TLS MITM
    interception was added and line 318 of `docs/OPERATIONS.md` says `mitm` is
    the default.
  - `docs/ROADMAP_V3.md:265-266`: "`aegis/tool_manifests.py` ... returns raw
    `stdout`/`stderr` with no normalized findings/coverage" while line 255
    says versioned fail-closed parsers normalize findings, facts and coverage.
  - `docs/ROADMAP_V3.md:306-308`: "`aegis/proof_harnesses.py` is loopback-only
    with four GET-only harnesses and no request bodies/credentials/OOB
    callbacks" while lines 297-301 and README line 19 describe
    `json_body_canary`, `idor_two_account` and `ssrf_callback`.
- **Why it matters:** The roadmap is a public planning and provenance record.
  Present-tense "Current state" text that says `CONNECT` is refused, parsers
  are not normalized, or only four harnesses exist contradicts both the
  Wave 2 status and the implemented behavior on the same page. An operator or
  audit reader cannot tell whether the Wave 2 status or the "Current state"
  block is authoritative.
- **Required fix:** Update these four "Current state" bullets to describe the
  fixed Wave 2 tree (with their remaining caps), or relabel them explicitly as
  "Pre-Wave-2 baseline" so they cannot be read as current behavior. Do not
  expand the Wave 2 claims beyond the recorded PARTIAL status.
- **Acceptance check:** No present-tense "Current state" sentence under
  V3-03..V3-06 contradicts the Wave 2 status above it or the implemented
  behavior; `python3 -m unittest tests.test_release_artifacts` still passes.

### PR2R3-2 — Low — Fixed local commit `0276f1c9` and its full local test run are missing from README/trackers

- **Where:** `README.md:17`, `README.md:31`, `README.md:35`,
  `docs/ROADMAP_V3.md:581-590`, `docs/EXPERTS_V3.md:107`,
  `docs/reviews/v3-wave-2-round-2-fixes.md:1-15,110-116`.
- **Evidence:** README says only "round-2 fixes are local after the pushed head
  and not yet pushed or CI-run" and "focused suites pass on the final tree";
  the trackers say "round-2 fixes are local after `22186a82`". The round-2 fix
  record reports `Ran 1203 tests in 190.225s`, `OK (skipped=15)` on the fixed
  tree, but none of README/ROADMAP/EXPERTS names local commit `0276f1c9`.
- **Why it matters:** Provenance records should let a reader tie the reviewed
  fixed tree and its full local test result to an exact commit, as the
  round-2 fix record does for `22186a82`. This is a completeness gap, not a
  false claim.
- **Required fix (optional/low):** After the round-3 fixes are committed and
  pushed, update README, ROADMAP §5, EXPERTS §5 and the next fix record with
  the exact new head, tree, CI/Security run IDs and local full-suite result.
  If the fixed local commit is referenced before pushing, name `0276f1c9`.

## 3. What was NOT verified

- GitHub CI/Security runs on the fixed local commit `0276f1c9`: they do not
  exist yet because the commit is not pushed. CI `53135901640` and Security
  `53135901648` are reported evidence for the earlier pushed head `22186a82`,
  not for this fixed tree.
- Docker/Compose/Kind/Playwright/PostgreSQL/Go/console jobs were not run by
  this reviewer on `0276f1c9`.
- Native `cryptography` paths (production native signing/AEAD and positive
  CONNECT TLS MITM handshake) were not run; `cryptography` is absent in this
  VM.
- Real Nuclei/sqlmap/Semgrep/nmap binaries and the Semgrep draft rule pack
  were not executed.
- Browser driver container, console live view, live LLM/GitHub/Neo4j adapters
  and the release workflow (no runs).
- Full Python suite was not rerun by this reviewer on `0276f1c9`; the reported
  1203-test result is a supplied fact. This reviewer ran
  `python3 -m unittest tests.test_release_artifacts tests.test_tool_parsers
  tests.test_tool_manifests` -> `Ran 72 tests ... OK`.

## 4. Verdict

CHANGES REQUIRED
