# V3 Wave 1 Round 2 — Product & Provenance Critic

Date: 2026-12-31. Reviewer: fresh Product & Provenance Critic (did not implement or fix Wave 1).
Base: `b0c8565` on branch `freebuff/production-roadmap`. Scope: round-1 fixes in
`docs/reviews/v3-wave-1-round-1-fixes.md`, full working-tree diff, and untracked
`docs/ROADMAP_V3.md`, `docs/EXPERTS_V3.md`, `docs/ARCHITECTURE_V3_ADDENDUM.md`,
`docs/reviews/v3-wave-1-round-1-*.md`, `tests/test_proof_semantics.py`,
`tests/test_audit_frontier.py`, `migrations/0005_audit_gaps_append_only.sql`.

## Area ratings

| Area | Rating | Reason |
|---|---:|---|
| Roadmap merge, ordering and traceability | 9/10 | Both reviews' findings/roadmap items are mapped, overlaps are merged, the ordering conflict is resolved explicitly, and V3-01 is now honestly marked PARTIAL/CAPPED. |
| Claim vs implementation and doc consistency | 9/10 | Weak harnesses are consistently documented as non-impact-capable under `aegis-proof-v2` across README, architecture, threat model, evaluation and supply-chain docs; stale-claim grep is clean. |
| Provenance and pinned sources | 9/10 | `docs/PROVENANCE.md` now covers v2/v3 modules and migrations with design inputs and clean-room/AGPL semantics-only status; pinned SHAs remain in `docs/pinned-sources.lock`. |
| CI and verification honesty | 7/10 | Base `b0c8565` CI/Security/live-adapter evidence is accurately labeled base-only; current-head CI/Security has not run and the GitHub description is still stale. |
| Developer and operator clarity | 8/10 | Addendum and `docs/OPERATIONS.md` document store capability, fail-closed errors, audit-gap markers, manifest fields, exit behavior and the reconciliation cap. |
| Expert panel and ownership clarity | 8/10 | One-writer-per-wave rule and cross-wave handoff table are present; one duplicate handoff row is a low clarity note. |

## Round-1 finding verification

| Round-1 finding | Status in round 2 | Evidence |
|---|---|---|
| PP-1 / S2 / AS-04 — proof docs still claimed weak harnesses could reach impact | **Resolved** | Current-behavior docs now state `xss_canary`/`reflected_canary`/`sql_canary` cap at `REPRODUCED`, `auth_diff` caps at `CORROBORATED`, all four are non-impact-capable, `aegis-proof-v2` is current, v1/versionless payloads fail closed, and only `proof.lab_demo` currently reaches `IMPACT_DEMONSTRATED`. Tool description updated in `aegis/proof_harnesses.py:788-792`. Stale-claim grep found only accurate rejection wording. |
| PP-2 — V3-01 partial work not recorded as a cap | **Resolved** | `docs/ROADMAP_V3.md:75-84` marks V3-01 PARTIAL/CAPPED with remaining browser-execution and two-identity IDOR impact oracles deferred to V3-04/V3-06; `docs/ARCHITECTURE_V3_ADDENDUM.md` §1 states the same and retains the acceptance rows. |
| PP-3 — new frontier/audit contract undocumented | **Resolved** | `docs/ARCHITECTURE_V3_ADDENDUM.md` §§2–3 documents `capabilities()`/`STORE_CAP_ATOMIC_CHANGE`, fail-closed `STORE_ATOMIC_CHANGE_REQUIRED`, explicit single-process `allow_process_local=True`, append-only `audit_gaps`, manifest fields, exit behavior and the reconciliation cap; linked from README, architecture and operator docs. |
| PP-4 — provenance ledger covered only v0.1/v1.0 | **Resolved** | `docs/PROVENANCE.md` scope now names `ARCHITECTURE_V2.md`, `ARCHITECTURE_V4.md` and the V3 addendum; the v2/v3 ledger covers planners/frontier, proof harnesses, tooling, proxy, sessions, gateway/providers, storage, migrations 0002–0005, benchmarks, fuzz/security, control plane, console/E2E and deploy/scripts. |
| PP-5 — expert ownership overlaps | **Resolved (with low note)** | `docs/EXPERTS_V3.md` adds a wave-specific one-writer-per-file rule and cross-wave handoff table assigning `proof_harnesses.py`, `runner.py`, `sessions.py` and `policy.py` to one active writer per wave. Low note below on a duplicate handoff row. |
| PP-6 — head CI and GitHub description open | **Partially resolved / open verification gate** | Docs now label base-only evidence and include the manual-action checklist with exact wording and owner (`docs/ROADMAP_V3.md:147-157`). However no commit/push exists on this branch (`git log` HEAD is still `b0c8565`; remote has no `freebuff/production-roadmap` branch), so current-head CI/Security has not run; `gh api repos/knarayanareddy/Cerebrus --jq .description` still returns `Autonomous Hacking Agent for Red Team`. See PP-R2-1. |

## Findings

### PP-R2-1 — Medium — Current-head CI/Security evidence and repository-description action remain open before V3-02 can close

- **Where:** `docs/ROADMAP_V3.md:147-157`, `docs/ROADMAP_V3.md:523-529`,
  `README.md:15`, `docs/PROVENANCE.md:25`, `docs/reviews/v3-wave-1-round-1-fixes.md`.
- **Evidence:** `git log -3 --oneline` shows HEAD `b0c8565` with Wave 1 changes
  uncommitted; `git ls-remote --heads https://github.com/knarayanareddy/Cerebrus.git freebuff/production-roadmap`
  returns no branch; `gh api repos/knarayanareddy/Cerebrus --jq .description`
  returns `Autonomous Hacking Agent for Red Team`; base CI run `52787951375`
  was independently re-fetched and is `success` on `b0c8565`.
- **Why it matters:** The docs honestly label the base evidence, so there is no
  false claim. But V3-02's acceptance check requires CI and Security green on the
  implementation head plus aligned repository description. Neither can be
  verified from the current uncommitted tree, and the stale GitHub description
  is still a user-visible claim contradicting the deterministic-default docs.
- **Required fix:** Commit and push the feature branch (draft PR only; never
  push to `main`), let CI and Security run on the new head, and record the run
  URLs/results in the Wave 1 record and status docs while keeping `b0c8565`
  evidence labeled base-only. A human maintainer must update the GitHub
  repository description to accurate wording (for example
  `Evidence-first authorized assessment platform (AEGIS)`) or explicitly record
  a deferral with the exact wording; agents must not change GitHub settings.
- **Acceptance check:** New-head CI and Security runs are green and linked from
  the Wave 1 record/docs; docs clearly distinguish base `b0c8565` runs from the
  new-head runs; GitHub description is updated by an authorized human or
  recorded as an open manual action with owner and verification command.

### PP-R2-L1 — Low (optional) — Duplicate proof-module row in the handoff table

- **Where:** `docs/EXPERTS_V3.md:49` and `docs/EXPERTS_V3.md:52`.
- **Evidence:** Both rows list `aegis/proof_harnesses.py` with the same Wave 1
  and Wave 2 writers; the later row adds `proof.py`/`findings.py` rules.
- **Why it matters:** It does not make ownership ambiguous, but duplicate rows
  invite drift when the table is updated for later waves.
- **Required fix (optional):** Merge the two rows into one handoff row or remove
  the duplicate file from the later row.
- **Acceptance check:** Each shared file has one handoff row.

## What was NOT verified

- No current-head GitHub Actions CI or Security run exists because the Wave 1
  changes are uncommitted and the branch is not pushed; only base run
  `52787951375` was re-fetched as success.
- The GitHub repository description was verified read-only as still stale; no
  GitHub settings were changed by this review.
- No release workflow run or tagged release exists.
- Docker, Compose, kind, Playwright browser E2E, local PostgreSQL concurrency
  tests and live LLM/GitHub/Neo4j adapters were not run by this product review.
- No XBOW/OWASP/reference-baseline benchmark was run; only the frozen local smoke
  result exists.
- Checks run by this critic: doc/static tests
  `tests.test_release_artifacts tests.test_deploy_manifests tests.test_pin_drift tests.test_compat_upgrade`
  → **79 tests OK**; Markdown relative-link check for edited docs → 0 missing;
  stale-claim grep → only accurate current wording; `git diff --check` clean;
  read-only `gh api`/`gh run view`/`git ls-remote` checks cited above.

## Verdict

**CHANGES REQUIRED** — PP-R2-1 is the single open Medium verification/process
gate (current-head CI/Security evidence and repository-description action).
All working-tree documentation/provenance findings PP-1 through PP-5 are
verified resolved, with only the low duplicate handoff-row note.
