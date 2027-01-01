# V3 Wave 1 Round 1 — Product & Provenance Critic

Date: 2026-12-31. Reviewer: fresh Product & Provenance Critic (did not implement Wave 1).
Base: `b0c8565` on branch `freebuff/production-roadmap`. Scope: full working-tree diff
plus untracked `docs/ROADMAP_V3.md`, `docs/EXPERTS_V3.md`,
`tests/test_proof_semantics.py`, `tests/test_audit_frontier.py`, against
`AGENTS.md` and Wave 1 items V3-01, V3-02, V3-07.

## Area ratings

| Area | Rating | Reason |
|---|---:|---|
| Roadmap merge, ordering and traceability | 8/10 | Both reviews' findings and roadmap items are mapped, overlaps are merged, and the order conflict is resolved explicitly; V3-01 completion status needs to be clearer. |
| Claim vs implementation and doc consistency | 4/10 | Proof-harness claims in README, `ARCHITECTURE_V4`, `THREAT_MODEL`, `EVALUATION` and `SUPPLY_CHAIN` still describe the old impact-capable behavior. |
| Provenance and pinned sources | 6/10 | Pinned SHAs and V3 review attribution are present; the provenance ledger still covers only v0.1/v1.0 and omits new V2/V3 modules while claiming a 2026-12-31 date. |
| CI and verification honesty | 7/10 | Base `b0c8565` CI/Security/skip evidence is accurately recorded and independently verified read-only; no CI run exists for the working-tree changes, and the GitHub description is still stale. |
| Developer and operator clarity | 5/10 | New fail-closed store capability, `allow_process_local`, audit-gap markers and manifest fields are not documented for developers/operators. |
| Expert panel and review-loop clarity | 6/10 | Panel and stop rule are clear; ownership rows overlap on several files, which conflicts with the disjoint-file rule. |

## Findings

### PP-1 — High — Binding docs and README still claim the downgraded harnesses can feed `IMPACT_DEMONSTRATED`
- **Where:**
  - `README.md:15` — says `aegis/proof_harnesses.py` probes are "wired through the trusted two-actor `record_proof()` path".
  - `README.md:17` and `README.md:267` — say harness plugin contracts are "accepted by `record_proof()`" / results accepted by `FindingService.record_proof()` with the same checks as `proof.lab_demo`.
  - `docs/ARCHITECTURE_V4.md:15-17,53-63` — continues to describe harness output/contracts as accepted by `record_proof()` for impact.
  - `docs/THREAT_MODEL.md:53,75,78` — rows 5, 27 and 30 still say `proof.harness` evidence can satisfy `record_proof()` with `impact_demonstrated: true`.
  - `docs/EVALUATION.md:41,261` — still calls auth-diff/canary probes "proof harnesses" and proposes connecting IDOR to `auth_diff` as a proof plugin without the new non-impact cap.
  - `docs/SUPPLY_CHAIN.md:98-102` — says `verify_harness_payload()` requires `contract_version == "aegis-proof-v1"`, while the code now requires `aegis-proof-v2` (`aegis/proof_harnesses.py:57,413`).
- **Evidence:** `git diff b0c8565 -- aegis/findings.py aegis/proof_harnesses.py` shows all four harness plugins have `impact_capable=False` and `record_proof()` rejects them for `IMPACT_DEMONSTRATED`; `grep` over the docs still finds the old claims above.
- **Why it matters:** The central promise of V3-01 is semantic truth in proof levels. A reader or operator who follows the README/architecture/threat model would believe `auth_diff`/reflection alone can still produce a signed impact proof. That is the exact overstatement the review found, now moved from code into docs. The supply-chain compatibility text is also factually wrong about the active contract version.
- **Required fix:** Update README, `docs/ARCHITECTURE_V4.md` (or a binding V3 addendum), `docs/THREAT_MODEL.md`, `docs/EVALUATION.md` and `docs/SUPPLY_CHAIN.md` to state: `xss_canary`, `reflected_canary`, `sql_canary` cap at `REPRODUCED`; `auth_diff` caps at `CORROBORATED`; none are impact-capable; `proof.harness` impact claims fail closed until class-specific impact oracles exist; only `proof.lab_demo` currently reaches `IMPACT_DEMONSTRATED`. Record the `aegis-proof-v1` to `aegis-proof-v2` change and add/keep a compatibility fixture proving an old v1 payload fails closed.
- **Acceptance check:** Grep of repo docs finds no claim that current `proof.harness` probes can be accepted as `IMPACT_DEMONSTRATED`; README/ARCHITECTURE_V4/THREAT_MODEL/EVALUATION/SUPPLY_CHAIN match `verify_harness_payload()` and `record_proof()`; a fixture/test pins the v1 rejection and a v2 accepted/rejected contract path.

### PP-2 — High — V3-01 is only partially implemented, but its remaining acceptance work is not recorded as a cap
- **Where:** `docs/ROADMAP_V3.md:80-102` requires (1) downgrading weak oracles, (2) adding class-specific impact oracles (browser execution benign marker and two-identity IDOR with ownership/equivalent-privilege controls), (3) versioning contracts, (4) mutation tests. Acceptance checks at lines 99-100 require IDOR two-principal and browser-execution proof behavior.
- **Evidence:** `aegis/proof_harnesses.py` now marks all four harness plugins `impact_capable=False`; `aegis/proof_harnesses.py:120-205` has no browser-execution or two-identity IDOR plugin; `tests/test_proof_semantics.py` tests refusal, not the new impact oracles. `docs/ROADMAP_V3.md:497-499` still says "roadmap only; Wave 1 starts", and the working tree is uncommitted, so no wave-closure record exists.
- **Why it matters:** The safety direction is correct (fail closed), but the roadmap's V3-01 definition of done is not met. If this wave closes or the README is read as if `proof.harness` still supplies class-specific proof, the roadmap loses traceability and the next wave may assume browser/IDOR impact oracles exist.
- **Required fix:** Either implement the browser-execution and two-identity IDOR impact oracles in this wave, or explicitly mark V3-01 as partial/capped in `docs/ROADMAP_V3.md` and the wave summary with the remaining acceptance items deferred to V3-04/V3-06. Do not mark V3-01 complete or remove the acceptance rows.
- **Acceptance check:** A reviewer can read the roadmap and wave record and see exactly whether V3-01 is complete or capped; if capped, the cap names the missing browser/IDOR impact oracle acceptance checks and no doc claims they exist; if implemented, tests prove both positive and negative cases.

### PP-3 — Medium — New frontier/audit safety contract is not documented for developers or operators
- **Where:** `aegis/frontier.py` now requires stores to advertise `capabilities()` with `STORE_CAP_ATOMIC_CHANGE` and raises `STORE_ATOMIC_CHANGE_REQUIRED` unless `allow_process_local=True`; `aegis/store.py` adds `audit_gaps`, `audit_status()` and `AuditWriteError`; `aegis/planner.py` marks goals/facts/intents with `audit_degraded` and missing event state; `aegis/runner.py` adds manifest fields. Existing docs do not describe these fields or the opt-in.
- **Evidence:** `git diff b0c8565 -- aegis/frontier.py aegis/store.py aegis/planner.py aegis/runner.py`; `grep` for `allow_process_local|audit_degraded|audit_gap` across `README.md` and `docs/` matches only the new roadmap/review records, not architecture/operator docs. `README.md:15` still broadly says "atomic cross-process claims" without the capability caveat. `docs/ARCHITECTURE_V2.md:41-55` lists the old `Frontier` constructor and behavior without `allow_process_local` or capability failure.
- **Why it matters:** Operators upgrading custom or in-memory stores will hit a new fail-closed error; developers adding a store need to know the capability contract; auditors need to know where `audit_degraded`/`audit_gas` are surfaced and why incomplete status is expected. Undocumented contract changes make the production path hard to operate and easy to misread.
- **Required fix:** Document the V3-07 store capability contract, the fail-closed default, the explicit single-process opt-in only, audit-gap marker semantics, and run-manifest fields in the binding architecture/contract doc (or a dated V3 addendum/ADR) and in the operator/developer docs; update `README.md` wording `atomic cross-process claims` to be conditional on the store capability. Ensure the run-manifest schema/docs match the new fields.
- **Acceptance check:** A developer implementing a custom store can find the required capability and error code; an operator can find what `audit_degraded`/`audit_gaps` mean and when a run is incomplete; docs and schema/tests agree.

### PP-4 — Medium — Provenance ledger date/input update overstates its coverage of current modules
- **Where:** `docs/PROVENANCE.md:3-5` says every module is written against `ARCHITECTURE_MVP.md`/addendum/`ARCHITECTURE_V1.md`; line 29 titles the ledger "Core module ledger (v0.1 + v1.0)"; the table (lines 31-64) omits new V2/V3 modules such as `aegis/proof_harnesses.py`, `aegis/planner.py`, `aegis/frontier.py`, `aegis/static_analysis.py`, `aegis/tool_manifests.py`, `aegis/proxy.py`, `aegis/api_intake.py`, `benchmarks/**`, and `migrations/0002..0004`.
- **Evidence:** `git diff b0c8565 -- docs/PROVENANCE.md` adds 2026-12-31 date, V3 ZIP attribution and verification evidence, but leaves the ledger scope/rows unchanged; the current `aegis/` tree contains those modules (see `ls aegis` and `git diff --name-only b0c8565`).
- **Why it matters:** The provenance ledger is the repo's answer to "where did this code come from?" Updating its date and adding V3 review inputs while still saying every module was written only against v1 contracts leaves new modules unaccounted for in the provenance record. This is especially important because the repo keeps "clean-room" provenance claims.
- **Required fix:** Extend the ledger scope statement and add a v2/v3 module section (or rows) for every new module and adapter, with upstream inspiration and reuse status (including "clean-room" where true); note the V2/V4 contracts (`ARCHITECTURE_V2.md`, `ARCHITECTURE_V4.md`) and the 2026-12-31 review dashboards as design inputs. Do not claim copied code; keep AGPL semantics-only note.
- **Acceptance check:** Every file/module added since v1.0 appears in the ledger or a scoped "new in v2/v3" table with a reuse status; the ledger's scope sentence matches the repo tree and contracts; no stale "only v1" wording remains.

### PP-5 — Medium — Expert ownership table overlaps files across concurrent experts
- **Where:** `docs/EXPERTS_V3.md:26-35`; text at lines 19-21 says each expert owns only its row and shared files stay with the orchestrator. `aegis/proof_harnesses.py` is owned by both Proof Integrity (line 26, V3-01) and Sessions & Proof Coverage (line 31, V3-06); `aegis/runner.py` appears under Runtime & Crypto (line 28, V3-03), Sessions & Proof Coverage (line 31, V3-06), and Planner & Assurance (line 32, V3-07/V3-08); `aegis/sessions.py` is split by comment between Browser & Traffic (line 29, V3-04) and Sessions & Proof Coverage (line 31, V3-06); `aegis/policy.py` appears under Browser & Traffic (line 29) while V3-06 also lists it in its roadmap Files.
- **Why it matters:** The point of the panel setup is parallel work with disjoint files. The table currently permits two or more agents to edit the same module in one wave (and even names the same file under different waves without a handoff rule), which creates merge conflicts and unclear ownership — exactly what the v2 loop process tried to avoid.
- **Required fix:** Make the ownership table wave-specific or state an explicit one-writer-per-wave rule with file handoff at wave boundaries; assign each shared file to one active writer per wave (with read-only interfaces for others), and update roadmap Files lists where they conflict.
- **Acceptance check:** No file is listed as owned by two experts in the same wave, or the doc explicitly defines the sequential ownership handoff and orchestrator merge rule; each V3 item has one accountable owner per file.

### PP-6 — Medium — V3-02 verification evidence is scoped only to the base commit; working-tree head and GitHub description remain open
- **Where:** `README.md:5,34-35,45,303`; `docs/RELEASE.md:8-24,158-210`; `docs/EVALUATION.md:1-10,264-285`; `docs/PROVENANCE.md:21-26`; `docs/ROADMAP_V3.md:108-141,497-499`. These docs correctly cite CI run `52787951375` on `b0c8565`, Security runs `52787951753`/`52955145272`, and skipped live-adapter run `52950928832`, but the working-tree Wave 1 changes have not run in CI and the external GitHub repository description is still `Autonomous Hacking Agent for Red Team`.
- **Evidence:** Read-only verification in this review: `gh run view 52787951375` is `success` on `headSha b0c8565...` with all 11 jobs green; `gh run view 52950928832` is success on `b0c8565`; `gh run list --workflow release.yml` returns no runs; `gh api repos/knarayanareddy/Cerebrus --jq .description` returns `Autonomous Hacking Agent for Red Team`. `docs/ROADMAP_V3.md:118-121` requires CI green on the implementation head and V3-02's label work includes aligning the repository description.
- **Why it matters:** The docs honestly label the base commit, so this is not a false claim; however V3-02 cannot close until the new head runs CI/Security and the GitHub description (a user-visible claim) is corrected by a human with permission. Leaving the stale description outside the repo checklist makes the production-readiness/traceability gap easy to miss.
- **Required fix:** After committing/pushing the wave branch, run CI/Security on the new head and record the run URLs/results in the wave record and docs; keep base-run evidence labeled as base-only. Add an explicit manual-action checklist item for the GitHub repository description with owner/verification. Do not let agents change GitHub settings without human authorization.
- **Acceptance check:** New-head CI and Security runs are green and linked from the Wave 1 record; docs distinguish base `b0c8565` runs from current-head runs; GitHub description is updated by an authorized human or explicitly recorded as open with the exact required wording.

## Explicitly NOT VERIFIED in this review

- No CI run exists for the uncommitted working-tree changes; only base `b0c8565` runs were verified read-only.
- No release workflow run and no tagged release exist.
- Live adapters/LLM providers, live GitHub PR publish, live Neo4j and live tool binaries were not run; the live-adapter run was skipped without secrets.
- Docker, Compose, kind, Playwright browser E2E and local PostgreSQL `atomic_change` tests were not run in this product review.
- No XBOW, OWASP or reference-baseline benchmark was run; only the frozen local smoke result exists.
- This review ran: `git diff --check` (clean); `/opt/homebrew/bin/python3.13 -m unittest tests.test_release_artifacts tests.test_deploy_manifests tests.test_pin_drift tests.test_compat_upgrade` (79 tests OK); focused `tests.test_proof_semantics tests.test_proof_harness tests.test_audit_frontier` (26 tests OK); Markdown relative-link check for edited docs (no missing targets); read-only `gh run view`/`gh run list`/`gh api` checks cited above. Full Python/Go/console suites and PostgreSQL tests were left to the orchestrator/assurance pass.

## Verdict

**CHANGES REQUIRED** — fix PP-1 through PP-6 (all High/Medium) before Wave 1 can close. The roadmap merge and ordering are sound, and the base-commit CI evidence is honest, but the proof-harness documentation now contradicts the code, V3-01's remaining acceptance work needs an explicit status/cap, and the new frontier/audit contract and provenance/ownership records need to be brought in line.
