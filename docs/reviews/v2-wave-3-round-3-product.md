# v2 Wave 3 — Round 3 — Product & Provenance Critic

- Scope: Wave 3 (V2-07, V2-08, V2-09, V2-10), uncommitted working tree on branch
  `freebuff/186f5358ba4d2835c4843a04`
- Date: 2026-12-30
- Reviewer: fresh Product & Provenance Critic (did not implement or fix this wave)
- Prior records: `docs/reviews/v2-wave-3-round-2-product.md`,
  `docs/reviews/v2-wave-3-round-2-fixes.md`
- Verdict: **NO FURTHER REQUIRED CHANGES**

## Commands run

- Reads of `docs/reviews/v2-wave-3-round-2-product.md`,
  `docs/reviews/v2-wave-3-round-2-fixes.md`, `README.md`,
  `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md`, `docs/THREAT_MODEL.md`,
  `docs/ARCHITECTURE_V2.md`, `docs/ARCHITECTURE_V1.md`,
  `docs/adr/0014-planner-state-models.md`, `deploy/README.md`,
  `deploy/docker/**`, `AGENTS.md`, and `git status --short`.
- Acceptance greps:
  - `grep -n "none is shipped\|no browser driver" README.md` → no output.
  - `grep -rn -i "hardened" README.md docs/ARCHITECTURE_V2.md docs/ROADMAP_V2.md deploy/README.md deploy/docker/browser/Dockerfile` → only negated disclaimers (`README.md:243` crypto note, `README.md:246`, `docs/ARCHITECTURE_V2.md:123`, `deploy/docker/browser/Dockerfile:5`).
  - `grep -n "proof.lab_demo\|proof.harness" AGENTS.md` → `AGENTS.md:13` lists both trusted tools.
  - `grep -n "Delivered in Wave 3 as\|Wave 3 (V2-07" docs/ROADMAP_V2.md` → delivered-scope note at `:231` and status at `:383`.
- Targeted tests: `/opt/homebrew/bin/python3.13 -m unittest tests.test_deploy_manifests tests.test_tool_manifests tests.test_proxy tests.test_browser` → `Ran 58 tests in 10.802s`, `OK (skipped=1)`. (Default `python3` here is 3.9 and cannot import the package; full suite was last observed at `Ran 989 tests`, `OK (skipped=32)`.)

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation and honest labels | 8/10 | Browser driver wording is consistent across README, contract, roadmap and Dockerfile; no unqualified "hardened" or "none is shipped" claim remains. |
| ADR / models contract consistency | 8/10 | ADR-0014 matches `intents` + `intent_executions`, the actual typed tables/ALTERs in `0003_planner.sql`, and the memory embedding constants. |
| Deployment manifests and migration path | 8/10 | Both new Dockerfiles build from repo root, `deploy/README.md` lists them and the proxy env vars; static COPY/deploy tests pass; images still unbuilt here. |
| README / roadmap / tracker accuracy | 8/10 | README counts (989/32), migration list, Wave 3 additions/caps and roadmap V2-10 delivered scope are accurate; tracker/status and loop-summary remain to be finalized after this verdict per process step 8. |
| Developer onboarding and usability | 8/10 | Wave 3 library/worker entry points are documented with names that match code; default CLI/scan path is clearly stated unchanged. |
| Roadmap scope and provenance completeness | 8/10 | V2-09 benchmark cap and V2-10 delivered scope/caps are recorded, the V2-10 plan paragraph has a "Delivered in Wave 3 as" note, and AGENTS.md proof rule matches `PROOF_TOOLS`. |

## 2. Round-2 Medium finding disposition

| ID | Status | Evidence |
|---|---|---|
| PROD2-1 (Medium) | Fixed | `README.md:15`: "a draft container manifest exists under `deploy/docker/browser/` but is unbuilt and unverified here, so without a configured driver it returns `BROWSER_UNAVAILABLE`". Consistent with `:17`, `:19`, `:42`, `:246`. Grep for "none is shipped"/"no browser driver" returns nothing. |
| PROD2-2 (Medium) | Fixed | `README.md:246` and `docs/ARCHITECTURE_V2.md:123` now say "draft browser driver container manifest" and state it is not a claim of hardened runtime posture; `docs/ROADMAP_V2.md:221-238` drops "hardened" from the plan and adds the delivered-scope/caps note. Grep shows only negated disclaimers. |
| PROD2-3 (Medium) | Fixed | `AGENTS.md:13` rule 4 now names the trusted proof tools `proof.lab_demo` and Wave 3 `proof.harness` with all checks (two distinct actions and actors, valid evidence, `impact_demonstrated: true`, `cleanup: sandbox_destroyed`, matching rule/asset/finding, never weaken). Matches `aegis/findings.py` `PROOF_TOOLS`. |

## 3. Findings

No Blocker, High or Medium findings.

## 4. Low notes (optional; not blocking)

- **L-1 — Final bookkeeping after this verdict.** `docs/EXPERTS_V2.md:83` still says "round 2 pending", `docs/ROADMAP_V2.md:383` still says "critic loop in progress", and `docs/reviews/v2-wave-3-loop-summary.md` is not written yet. Per `docs/EXPERTS_V2.md` section 4 step 8 and the process brief, the orchestrator updates the tracker/roadmap to "Closed" and writes the loop summary (including residual Low notes and unverified caps) after the round-3 verdicts and before merge. Not a defect in the Wave 3 code/docs as they stand mid-loop.
- **L-2 — Unverified surfaces remain labeled.** Docker images, PostgreSQL/pgvector execution of migration 0003 and `PgVectorMemoryStore` parity, real Nuclei/sqlmap/Semgrep/nmap binaries, live OpenAI/Ollama embeddings, real Chromium/Playwright runs and CI runs are explicitly labeled unverified in README/roadmap/threat model. Keep those labels.

## 5. What was NOT verified

- **Docker / Compose / Kubernetes:** no Docker daemon or cluster here; proxy and browser images were checked statically (COPY paths, Dockerfile text, tests) and were not built or run.
- **PostgreSQL 16 + pgvector:** no server or `psycopg`; `migrations/0003_planner.sql` and `PgVectorMemoryStore` parity tests skip here and need the CI PostgreSQL job.
- **Live providers and services:** OpenAI/Ollama embeddings, Neo4j, GitHub and any remote host were not called; only loopback fakes exist.
- **Real browser and external tools:** no Chromium/Playwright and no `nuclei`, `sqlmap`, `semgrep` or `nmap` binary here; manifest wrappers/version probes were tested with mocks only.
- **CI / release / console:** GitHub Actions runs, image builds, Compose/kind smokes and console builds/click-through were not run here (`console/node_modules` absent). Full 989-test suite was reported by the orchestrator, not re-run in this critic run (58 targeted tests were run here).

## 6. Final verdict

**NO FURTHER REQUIRED CHANGES**

All three round-2 Product Medium findings are fixed with consistent wording and
acceptance checks passing. Earlier High findings (PROD-1, PROD-2) remain fixed.
Optional Low notes (final tracker/loop-summary bookkeeping, unverified labels) do
not block Wave 3 closure.
