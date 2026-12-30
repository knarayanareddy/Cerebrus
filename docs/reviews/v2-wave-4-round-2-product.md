# Cerebrus — AEGIS v2 Wave 4 — Product & Provenance Critic — Round 2

Date: 2026-12-30
Scope: V2-11..V2-15 at commits `3872c3b` and `800341e` (branch
`freebuff/multi-agent-ai-penetration-testing-tool`). Reviewer: fresh Product &
Provenance Critic (did not implement or fix this wave).

## Commands run

- `git log -3 --oneline`, `git status --short` (clean at `800341e`).
- Read `README.md`, `docs/EVALUATION.md`, `docs/UPSTREAM_MAPPING.md`,
  `docs/RELEASE.md`, `docs/THREAT_MODEL.md` rows 15/19/32, `docs/PRODUCT_CHARTER.md`
  G10/G11 and status note, `docs/ROADMAP_V2.md` Wave 4 section,
  `docs/EXPERTS_V2.md` row 4, `docs/OPERATIONS.md`, `docs/SUPPLY_CHAIN.md`,
  `docs/BENCHMARKS.md`, `docs/DRILLS.md`, `releases/benchmarks/README.md`,
  `benchmarks/README.md`, `docs/reviews/v2-wave-4-round-1-product.md` and
  `docs/reviews/v2-wave-4-round-1-fixes.md`.
- `python3.13 benchmarks/publish_result.py --check
  releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json` → `valid: true`,
  `dirty: false`, source commit `3872c3bb44269e07f0006b99e4bfe01f73ad271d`,
  blind 2 passed/1 unsupported, hinted 1 passed, 0 failed/incomplete/error.
- `shasum -a 256 -c local-lab-smoke-3872c3bb.json.sha256` → OK; SHA-256 matches
  `56c2f35e66ffe252b8ece8715d7c5e25ac6c368a0874fd8903a41f12d3045cad` in
  `releases/benchmarks/README.md`; file provenance matches runner/schema hashes
  and scanner ruleset `1.1`.
- `python3.13 scripts/scan_secrets.py` → `{"count": 0, "ok": true}`.
- Stale-claim grep for `production ready`, `autonomous red team`, `better than
  all four`, `hardened`, `No public benchmark`, `no MFA`, `?token=`, `nine line
  regex`, `rc.0`, `0693437.json`, `future work (V2-12)`: only negative/non-claim
  wording or historical records remain outside `docs/reviews/`; the old rc.0
  result is gone.
- Relative-link check over `README.md`, `docs/*.md` and
  `releases/benchmarks/README.md`: one broken link (PROD4R2-1).

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation and honesty labels | 8/10 | Core wording remains non-production/non-parity; caps for reference baselines, XBOW, live services, CI and drills stay explicit. |
| Roadmap/experts/README/threat-model consistency | 7/10 | Wave 4 status and caps are recorded, but README still asserts a loop-summary file that does not exist and a stale test count (PROD4R2-1). |
| Frozen result links, checksum and provenance | 9/10 | Clean-tree provenance, checksum sidecar and `--check` all pass; exact path/commit/hash are in `releases/benchmarks/README.md`, though EVALUATION/UPSTREAM only point to that file (PROD4R2-2). |
| Provenance of fixtures, synthetic keys and new tools | 8/10 | Synthetic-key and corpus docs remain explicit; no new runtime dependencies; secret scan clean. |
| Developer onboarding and documented commands | 7/10 | Wave 4 commands and doc links are present, but the README benchmark check uses a placeholder path and the status line has a typo (PROD4R2-1). |
| CI/workflow docs and supply-chain policy consistency | 7/10 | Exception registry/CI policy/coverage baselines agree after Round 1; CI runs remain unverified locally as capped. |
| Deploy/TLS/operations docs and caps | 8/10 | OPERATIONS and deploy/TLS are clear and labeled unverified; THREAT_MODEL row 19 retention wording lags the operator-driven script (PROD4R2-3). |
| Benchmark/chaos numbers traceability | 8/10 | BENCHMARKS/DRILLS record commit, dirty flag, platform, commands and caps; frozen result is clean. |
| Migration numbering and release notes | 8/10 | `0004_identity.sql`, RELEASE section 6 and Operations agree; single-replica/unverified caps stated. |
| License/notices for new dependencies | 9/10 | No new Python/Go runtime dependencies; tooling is stdlib/CI-only. |

## 2. Findings

### PROD4R2-1 — Medium — README verification/status block is stale and links to a missing file

- **Where:** `README.md:8`, `README.md:31`, `README.md:299`.
- **Evidence:**
  - `README.md:31` says "Tested: 1061 Python tests OK", but the Round 1 fix
    verification (and `docs/reviews/v2-wave-4-round-1-fixes.md`) records
    `1079` tests `OK (skipped=32)`. The count predates the Round 1 tests added by
    V2-11/V2-13/V2-14/V2-15.
  - `README.md:8` says "the critic loop record is in
    `docs/reviews/v2-wave-4-loop-summary.md`", and `docs/EXPERTS_V2.md:84`
    references the same file, but `docs/reviews/v2-wave-4-loop-summary.md` does
    not exist in the current tree. The relative-link check reports this broken
    link.
  - `README.md:8` says "local change/scale drills" (typo for chaos/scale), and
    `README.md:299` uses `releases/benchmarks/<version>/<result>.json` rather
    than the published `releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json`.
- **Why it matters:** The README is the primary verification and onboarding
  surface; a stale test count and a broken loop-record link are inaccurate
  claims in the tree, and the placeholder command cannot be copied as-is.
- **Required fix:** Update the README test count to the final measured run
  (after all code/test changes) and fix "change/scale" to "chaos/scale". Either
  create `docs/reviews/v2-wave-4-loop-summary.md` as part of loop closure before
  the final commit, or link only to an existing file until it is created. Use the
  exact frozen result path in the README Tests command.
- **Acceptance check:** `README.md` test count matches the full-suite output;
  relative-link check reports no broken links; the Wave 4 README command points
  at the published result and `publish_result.py --check` passes with it.

### PROD4R2-2 — Low — EVALUATION/UPSTREAM do not state the exact published path, commit and checksum

- **Where:** `docs/EVALUATION.md` top status and "Published frozen local result"
  section; `docs/UPSTREAM_MAPPING.md` "Published evaluation result" block.
- **Evidence:** Both documents say the result is under `releases/benchmarks/` and
  tell the reader to see `releases/benchmarks/README.md` for the exact path,
  commit and SHA-256. The exact values are present in
  `releases/benchmarks/README.md` and the result file, so no false claim is
  made, but the two primary narrative documents require an extra hop and do not
  themselves satisfy the Round 1 requirement to state the published path.
- **Why it matters:** Readers of EVALUATION or UPSTREAM_MAPPING cannot verify the
  frozen result without a second lookup; a single broken/renamed pointer would
  hide the provenance.
- **Required fix:** Add the exact file path
  (`releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json`), source
  commit `3872c3bb44269e07f0006b99e4bfe01f73ad271d` and SHA-256
  `56c2f35e66ffe252b8ece8715d7c5e25ac6c368a0874fd8903a41f12d3045cad` to both
  summaries (keeping the local-smoke/non-comparative cap).
- **Acceptance check:** The exact path, commit and checksum in both documents match
  the file, its sidecar, and `releases/benchmarks/README.md`.

### PROD4R2-3 — Low — THREAT_MODEL row 19 retention wording lags the delivered script

- **Where:** `docs/THREAT_MODEL.md:67` row 19 residual cell.
- **Evidence:** Row 19 still says "no automatic retention/deletion job" while
  Wave 4 V2-13 delivered operator-driven `scripts/retention_job.py` and
  `docs/OPERATIONS.md` documents it with the explicit "no built-in scheduler"
  cap. The wording is defensible if read as "no automatic job", but a reader can
  misread it as no retention tooling at all.
- **Why it matters:** Threat-model residual text should match the delivered
  control and its cap, consistent with the updated row 15/row 32 wording.
- **Required fix:** Change row 19 to state that retention tooling is
  operator-driven (`scripts/retention_job.py`) with no built-in scheduler or
  automatic deletion job, and keep the existing plaintext/rotation caps.
- **Acceptance check:** Row 19 mentions the operator-driven script and the no-
  scheduler cap consistently with `docs/OPERATIONS.md` and `docs/RELEASE.md`.

## 3. Verification of Round 1 product findings

- PROD4-1: fixed (README/EVALUATION/UPSTREAM scanner and published-result lines
  updated; fixture table updated). Residual clarity issue tracked as PROD4R2-2.
- PROD4-2: fixed (exception registry wired through `scripts/check_exceptions.py`
  and CI policy docs).
- PROD4-3: fixed (dirty rc.0 removed; provenance required/refused; clean
  `v2.0.0-rc.1` result verified).
- PROD4-4: fixed (secret scan 0 findings; review artifact sanitized).
- PROD4-5: fixed (RELEASE section 6 rewritten; README deployment line notes
  `deploy/tls/` unverified example).
- PROD4-6: fixed (Darwin arm64 environment note; coverage baselines match
  measured 74.87%/87.7%).
- PROD4-7: fixed (Wave 4 commands added; placeholder path tracked in PROD4R2-1).
- PROD4-8: fixed (PRODUCT_CHARTER G10/G11 and UPSTREAM_MAPPING supersession
  pointers present).

## 4. Caps still open

Docker/Compose/kind, live PostgreSQL/pgvector and multi-worker scale, live
GitHub draft-PR idempotency, GitHub Actions/CI workflows, real-host TLS/backup/
rollback/key-rotation drills, live providers/browser/tool binaries, reference
baselines/XBOW and OIDC/SAML remain unverified or unimplemented and are recorded
as caps in ROADMAP_V2, OPERATIONS, SUPPLY_CHAIN, DRILLS and BENCHMARKS. No
unearned "production ready", "autonomous red team", "better than all four" or
unqualified "hardened" claim was found outside explicitly negative wording.

## Verdict

CHANGES REQUIRED
