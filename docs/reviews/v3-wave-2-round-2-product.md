# V3 Wave 2 — Round 2 Product, Provenance & Verification Review

Date: 2027-01-01. Reviewer: fresh independent product/provenance/verification
critic. Scope: exact pushed head
`22186a82fcf01563c26262cf0fbb716a2e91fcac` on `freebuff/production-roadmap`
(tree `4ac4c6163695cc31a0a930955f455741c6061f11`, equal to local HEAD
`3283e267` over `9e82b147`; items V3-03, V3-04, V3-05, V3-06 of
`docs/ROADMAP_V3.md`). The reviewer did not implement this wave. Reported CI
run `53135901640` and Security run `53135901648` passed on `22186a82`; an
earlier intermediate head `08aa0aeb` failed both checks at the Trivy image
scan because the worker image pinned `cryptography==44.0.0`, and the final
commit pins `cryptography==51.0.1` in the worker and proxy images.

**VERDICT: CHANGES REQUIRED**

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Claim vs implementation | 5/10 | Most README statements now match Wave 2, but two README lines still say the two-identity IDOR impact oracle is deferred and that `IMPACT_DEMONSTRATED` requires `proof.lab_demo` only (PR2R2-1). |
| Capability matrix and caps | 7/10 | Wave 2 caps are clear in README, `docs/OPERATIONS.md` and `docs/ROADMAP_V3.md`, but the README proof-boundary sentence contradicts the new harness list above it. |
| Pinned upstream sources / supply chain | 7/10 | Semgrep wording is corrected and both images pin `cryptography==51.0.1`; the round-1 fix record still names `44.0.0` (PR2R2-2). |
| Docs/release and operator onboarding | 7/10 | `docs/OPERATIONS.md` documents the Wave 2 variables, CA import, encryption boundary and Semgrep provenance; the README verification section still says Wave 2 is not CI-verified (PR2R2-2). |
| Deployment, CI and provenance evidence | 5/10 | CI/Security passed on `22186a82`, but README, `docs/ROADMAP_V3.md`, `docs/EXPERTS_V3.md` and the round-1 fix record still describe Wave 2 as local-only, unpushed, not CI-verified, and cite the wrong follow-up commit and old remote head (PR2R2-2). |
| Honest boundary (no production-ready overclaim) | 8/10 | Wave 2 is still labelled partial/capped and not production ready; image/native-crypto caps remain explicit. |

## 2. Findings

### PR2R2-1 — High — README still says the two-identity IDOR impact oracle is deferred and `IMPACT_DEMONSTRATED` requires `proof.lab_demo` only

- **Where:** `README.md:15`, `README.md:271`; implementation:
  `aegis/proof_harnesses.py` (`IMPACT_HARNESSES` includes `idor_two_account`
  and `ssrf_callback`; `IMPACT_HARNESSES`), `aegis/findings.py` trusted-layer
  acceptance, `tests/test_proof_classes.py`.
- **Evidence:**
  - `nl -ba README.md | sed -n '15p'`:
    "Class-specific browser and two-identity IDOR impact oracles remain
    deferred to V3-04/V3-06."
  - `nl -ba README.md | sed -n '271p'`:
    "`FindingService.record_proof()` rejects their impact claims;
    `IMPACT_DEMONSTRATED` currently requires pinned `proof.lab_demo`.
    Class-specific browser-execution and two-identity IDOR impact oracles are
    deferred to V3-04/V3-06"
  - Wave 2 registers `idor_two_account` and `ssrf_callback` as impact-capable
    harnesses (`aegis/proof_harnesses.py:57` `IMPACT_HARNESSES`), and
    `README.md:19` itself says "V3 Wave 2 adds two loopback-only
    impact-capable harnesses (`idor_two_account` ... and `ssrf_callback` ...)".
  - Round-1 Product finding PR2-1 acceptance check required that "no README
    sentence says ... that only `proof.lab_demo` can feed
    `IMPACT_DEMONSTRATED`"; the current README still fails that check.
- **Why it matters:** The public proof boundary is understated in one section
  and contradicted in another on the same page. An operator or assessor
  reading the optional-adapter section gets the wrong answer about which
  paths can reach `IMPACT_DEMONSTRATED`. This repeats the round-1 High
  product finding.
- **Required fix:** Update `README.md:15` and `README.md:271` to name
  `idor_two_account` and `ssrf_callback` as the Wave 2 loopback-only
  impact-capable harnesses with their pinned-fixture/same-origin/zero-baseline
  and two-action/two-actor/two-strong-approval requirements, keep
  `proof.lab_demo` as the other impact path, and state that only the
  browser-execution impact oracle remains unbuilt/deferred. Keep the
  `aegis-proof-v2` cap wording for the four non-impact harnesses.
- **Acceptance check:** `grep -n "only.*proof.lab_demo\|currently requires
  pinned.*proof.lab_demo\|two-identity IDOR impact oracles are deferred"` on
  `README.md` returns no stale claim; README describes all three impact paths
  consistently. `tests.test_release_artifacts` still passes.

### PR2R2-2 — Medium — Push, CI and image-pin provenance records are stale and contradict the pushed head

- **Where:** `README.md:17`, `README.md:31`, `docs/ROADMAP_V3.md:581-588`,
  `docs/EXPERTS_V3.md:107`, `docs/reviews/v3-wave-2-round-1-fixes.md:104,
  115-121`, `deploy/docker/worker.Dockerfile:14`,
  `deploy/docker/proxy/Dockerfile:21`.
- **Evidence:**
  - `README.md:31`: "V3 Wave 2 was tested locally only ... and was not
    CI-verified at the time of writing."
  - `README.md:17`: "the High/Medium findings are fixed locally. The Wave 2
    tree was built and tested locally only ..."; it names no pushed head or
    CI/Security run.
  - `docs/ROADMAP_V3.md:581-583`: "partial slices committed locally as
    `68bf7b7d` over `9e82b147`, plus follow-up local commit `2130e47d`;
    **not pushed and not CI-verified**".
  - `docs/EXPERTS_V3.md:107`: "In progress (committed locally at `68bf7b7d`
    and follow-up `2130e47d` over `9e82b147`; not pushed/CI-verified ...)".
  - `docs/reviews/v3-wave-2-round-1-fixes.md:121`: "The remote branch
    `freebuff/production-roadmap` remains at `f57f59a4` (Wave 1 tree
    `9e82b147`)" and lines 115-116 say round-2 critics have not run and Wave
    2 is "not pushed and not CI-verified".
  - `docs/reviews/v3-wave-2-round-1-fixes.md:104`: "worker image pins
    `cryptography==44.0.0` (matching the proxy)"; both Dockerfiles now pin
    `cryptography==51.0.1`.
  - Actual pushed head `22186a82fcf01563c26262cf0fbb716a2e91fcac` (tree
    `4ac4c616` equals local `3283e267`) has CI run `53135901640` passed (all
    12 jobs) and Security run `53135901648` passed; intermediate `08aa0aeb`
    failed both at the Trivy image scan with `cryptography==44.0.0` before
    the `51.0.1` pin.
- **Why it matters:** The repository's provenance records and public
  verification section deny CI evidence that exists on the exact head, cite a
  commit (`2130e47d`) and remote head (`f57f59a4`) that are not the reviewed
  tree, and record a superseded dependency pin. The review-loop acceptance
  and future audits cannot trace `22186a82` to its CI/Security runs from the
  docs. This repeats the class of round-1 PR2-5 (stale tracker provenance)
  and adds the new pin.
- **Required fix:** Update README lines 17 and 31, `docs/ROADMAP_V3.md`
  §5 Wave 2 block, `docs/EXPERTS_V3.md` §5 Wave 2 row, and
  `docs/reviews/v3-wave-2-round-2-fixes.md` (or the next fix record) to state:
  pushed head `22186a82` (tree `4ac4c616`, local `3283e267`), CI run
  `53135901640` passed, Security run `53135901648` passed, and the image pin
  `cryptography==51.0.1` with the reason (Trivy failure on `44.0.0`). Keep
  the round-1 fix record as history, but correct its PR2-4 line and its
  "Critic loop status" section with a dated update note instead of leaving
  false live claims. Keep "Wave 2 not closed / partial" until the round-2
  loop closes; do not claim production readiness.
- **Acceptance check:** `grep -n "not pushed\|not CI-verified\|2130e47d\|f57f59a4"
  README.md docs/ROADMAP_V3.md docs/EXPERTS_V3.md` has no stale Wave 2 status
  claim; the Wave 2 status names `22186a82`, CI `53135901640` and Security
  `53135901648`; `grep -n "44.0.0" docs/reviews/v3-wave-2-round-1-fixes.md`
  is either historical with a superseded note or replaced with `51.0.1`.

### PR2R2-3 — Low — README local test claim does not distinguish the pre-fix full-suite run from the final tree

- **Where:** `README.md:17`.
- **Evidence:** "The Wave 2 tree was built and tested locally only (full suite
  1196 tests OK, 15 skipped)". The full local suite was run on the pre-fix
  tree `68bf7b7d`; after the round-1 fixes and the `51.0.1` pin, only focused
  suites were run locally plus `tests.test_release_artifacts` (39 tests OK by
  this reviewer), while the full Python/PostgreSQL/Go/console/image jobs
  passed in CI on `22186a82`.
- **Why it matters:** Minor honesty/labeling gap: it implies a full local run
  exists for the final tree.
- **Required fix (optional/low):** Word the sentence as pre-fix local full
  suite plus post-fix focused suites, and cite the CI run on `22186a82` as
  the full-suite evidence for the final tree.
- **Acceptance check:** Sentence separates local pre-fix/focused runs from CI
  evidence accurately.

## 3. What was NOT verified

- Live GitHub API/CI logs were not re-fetched by this reviewer in the local
  VM; CI `53135901640` / Security `53135901648` results on `22186a82` are
  reported facts from the orchestrator, not re-verified here. The reviewer
  checked the local tree (`4ac4c616`) and docs.
- Docker/Compose/Kind image builds, worker/proxy containers in production
  mode, Kubernetes seccomp enforcement, rootless Podman/gVisor,
  AppArmor/SELinux, and a live Trivy scan were not run here.
- Native `cryptography` paths (TLS MITM positive handshake and native
  production crypto) were not run here (`cryptography` is absent from this
  VM).
- Real Nuclei, sqlmap, Semgrep and nmap binaries/tool images; the Semgrep
  draft rule pack was not executed.
- Browser driver container, Playwright session execution, console live view.
- Live LLM, GitHub and Neo4j adapters; release workflow (no runs).
- Full Python suite on the final tree was not rerun by this reviewer; only
  `python3 -m unittest tests.test_release_artifacts` (39 tests OK) and
  `python3 -m unittest tests.test_tool_parsers tests.test_tool_manifests`
  (32 tests OK) were run.

## 4. Verdict

CHANGES REQUIRED
