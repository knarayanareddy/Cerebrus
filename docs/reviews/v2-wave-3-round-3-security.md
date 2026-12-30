# Cerebrus — AEGIS v2 Wave 3 — Security Architecture Critic — Round 3

Date: 2026-12-30
Scope: V2-07, V2-08, V2-09, V2-10 (uncommitted Wave 3 working tree on branch
`freebuff/186f5358ba4d2835c4843a04`).
Reviewer: fresh Security Architecture Critic (did not implement or fix this wave).

## Commands run

- Read `docs/reviews/v2-wave-3-round-2-security.md`,
  `docs/reviews/v2-wave-3-round-2-fixes.md`, `AGENTS.md`,
  `docs/ARCHITECTURE_V2.md` and `docs/adr/0014-planner-state-models.md`.
- Doc/contract checks: `grep -rn -i "hardened" README.md docs/ARCHITECTURE_V2.md
  docs/ROADMAP_V2.md deploy/README.md deploy/docker/browser/Dockerfile` →
  only negated disclaimers (crypto side-channel note, browser "not a claim of
  hardened runtime posture", Dockerfile disclaimer); `grep -n "none is shipped\|no
  browser driver" README.md` → no output; `grep -n "proof.lab_demo\|proof.harness"
  AGENTS.md aegis/findings.py` → `AGENTS.md:13` lists both trusted tools and
  `aegis/findings.py:59` has `PROOF_TOOLS = frozenset({"proof.lab_demo",
  "proof.harness"})`; `grep -n "intent_executions\|typed table"
  docs/adr/0014-planner-state-models.md` → ADR matches the migration/generic
  document-store split; `find deploy -name "__pycache__"` → 0.
- Targeted: `/opt/homebrew/bin/python3.13 -m unittest tests.test_proxy
  tests.test_browser tests.test_proof_harness tests.test_frontier
  tests.test_autonomous_engine tests.test_planner tests.test_memory_v2
  tests.test_graph_v2 tests.test_tool_manifests tests.test_proof`
  → `Ran 121 tests in 15.172s`, `OK (skipped=1)`, exit 0.
- Full suite was not re-run by this critic; the orchestrator and round-2 critics
  observed `Ran 989 tests`, `OK (skipped=32)`, exit 0. No code or test changed
  after that run (round-2 fixes were docs/AGENTS only), and the targeted suite
  passes unchanged.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Trust boundaries and policy bypass | 8/10 | Planner/facts/memory stay advisory; actions remain on `ActionBroker.execute` + `policy.evaluate_action`; `AGENTS.md` rule 4 now matches the trusted `PROOF_TOOLS` allowlist. |
| Planner/frontier leases, fencing, tenancy | 8/10 | `Store.atomic_change` keeps claim/add/complete/fail/release atomic across processes with fence checks inside the transaction; `intent_executions` prevents duplicate handler execution on reclaim. |
| Egress, scope, redirects | 8/10 | Recording proxy re-checks requests and redirects and pins resolved IPs; harness disables redirect following and rejects non-2xx impact; browser driver refuses cross-origin navigation/redirects. |
| Proof gating and approvals | 8/10 | `record_proof()` accepts only `proof.lab_demo`/`proof.harness` with unchanged two-action/two-actor/cleanup/rule/asset/finding checks; unsupported classes fail closed. |
| Secrets and redaction | 8/10 | Proxy query/body/header redaction (including redirect `Location` values) holds; browser session URLs store path + query hash; harness is in-band `reflected_canary` with honest wording. |
| Prompt injection and LLM boundaries | 8/10 | Mentor/ChainAST/memory remain advisory; strict engagement scoping no longer spans the tenant when `engagement_id` is omitted. |
| Multi-tenancy | 8/10 | New stores/filters remain tenant and engagement scoped; fact lineage validates goal/intent/action scope; anchors validate evidence scope. |
| Browser and sandbox isolation | 7/10 | Draft Dockerfile pins Playwright/Chromium, drops `--no-sandbox` and disclaims hardened posture; real Chromium and the image remain unverified here. |
| Migration and deployment manifests | 7/10 | `0003_planner.sql` is additive/idempotent with aligned receipt and memory version columns; proxy entrypoint requires durable scope/store/evidence config and fails closed; images unbuilt here. |

## 2. Round-1 and round-2 finding disposition

| ID | Status | Evidence |
|---|---|---|
| SEC3-1 / A-5 | Still fixed | `aegis/proof_harnesses.py` redirect-refusing opener; `reflected_canary` in-band wording; redirect test passes in targeted run. |
| SEC3-2 | Still fixed | `aegis/sessions.py` redacted `last_url` + `last_url_query_sha256`; `tests/test_browser.py` passes. |
| SEC3-3 | Still fixed | `deploy/docker/browser/browser_driver.py` allowed-origin route abort and `BROWSER_REDIRECT_BLOCKED`; session fail-closed tests pass. |
| SEC3-4 / A-1 (High) | Still fixed | `aegis/store.py` atomic transaction + `aegis/frontier.py`; 4-process claim test and crash/reclaim test pass. |
| SEC3-5 / A-10 | Still fixed | `FactStore.record` goal/intent/action scope checks and compensating link writes; planner tests pass. |
| SEC3-6 / A-7 / PROD-5 | Still fixed | `proxy_entry.py` required env + durable `Store`/`EvidenceStore`; bounded in-memory receipts; proxy tests pass. |
| SEC3-7 / A-2 (High) | Still fixed | `AGENTS.md:13` and `aegis/findings.py:59` both list `proof.lab_demo` and `proof.harness`; proof/harness tests pass. |
| SEC3-8 / A-6 / PROD-4 | Still fixed | `deploy/docker/browser/Dockerfile` pinned Playwright/Chromium, no `--no-sandbox`; README/ARCHITECTURE_V2/ROADMAP only disclaim hardened posture; static tests pass. |
| SEC3-9 | Still fixed | Strict engagement scoping in SQLite and PG memory paths; omitted-engagement test passes. |
| PROD2-1 / PROD2-2 / PROD2-3 (docs) | Verified | README wording, negated "hardened" usage and `AGENTS.md` proof rule match the code and `docs/reviews/v2-wave-3-round-2-fixes.md`. No security impact from the doc-only round-2 changes. |

## 3. Findings

No Blocker, High or Medium findings. No new security defect found in the round-2
doc/`AGENTS.md` changes or in re-checking the Wave 3 security controls.

## 4. Low notes (optional; not blocking)

- **L-1 — `intent_executions` stores the handler result without redaction or size cap.** `aegis/frontier.py` persists `result` verbatim in the `intent_executions` document. Built-in/default handlers return only ids and summaries and this is internal store state rather than a report/log/prompt, but a custom handler could put sensitive or large data there. Consider redacting and capping the stored result in a later wave.
- **L-2 — `Frontier.record_execution` does not require the intent document to exist in scope.** It is an internal engine method and mints no trust; informational only.
- **L-3 — Tool version probe uses a substring match.** `aegis/tool_manifests.py` accepts a pinned version substring (for example `7.95` would match `7.950`); add a boundary-aware comparison if real tool strings prove ambiguous.
- **L-4 — Docker images, real browser/Chromium and PostgreSQL migration 0003 remain unverified here.** Keep the existing labels in README/threat model/roadmap.

## 5. What was NOT verified

- **Docker / Compose / Kubernetes:** no Docker daemon or cluster here; proxy and browser images were checked statically (COPY paths, pinned Playwright, env requirements) but not built or run.
- **Live browser / Chromium / Playwright:** absent; browser tests use fakes and driver unit helpers. Real cross-origin redirect handling in Playwright is unverified.
- **PostgreSQL 16 + pgvector:** no server or `psycopg`; `migrations/0003_planner.sql`, PostgreSQL-backed planner/proxy/browser tables and `PgVectorMemoryStore` parity tests skip here and need the CI PostgreSQL job.
- **Live model providers / Neo4j / GitHub:** not called; embedding providers and integrations use injected openers/fakes.
- **External tool binaries (Nuclei, sqlmap, Semgrep, nmap):** not installed; manifest argv/version/sandbox paths were tested with mocks only.
- **Proof harness real sandbox execution:** `_HARNESS_SCRIPT` and tool tests use loopback servers/mocked runners; full `run_sandboxed` with the harness was not exercised here.
- **Full 989-test suite:** not re-run by this critic; targeted 121 tests passed, and no code/test changed since the round-2 full-suite observation.
- **CI / release workflows:** GitHub Actions runs were not executed here.

## 6. Verdict

**NO FURTHER REQUIRED CHANGES**
