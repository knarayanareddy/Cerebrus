# Wave 3 (V2-07..V2-10) — Round 2 Correctness & Assurance Review

Date: 2026-12-30
Reviewer: fresh Correctness & Assurance Critic (did not implement or fix Wave 3)
Scope: uncommitted Wave 3 working tree (round-1 fixes applied):
`aegis/store.py`, `aegis/frontier.py`, `aegis/planner.py`, `aegis/findings.py`,
`aegis/proof_harnesses.py`, `aegis/tool_manifests.py`, `aegis/memory.py`,
`aegis/graph.py`, `aegis/proxy.py`, `aegis/sessions.py`, `aegis/runner.py`,
`aegis/models.py`, `migrations/0003_planner.sql`, `deploy/docker/**`, docs/reviews
and the new tests.

## Commands run

- `git status --short`; reads of `docs/reviews/v2-wave-3-round-1-assurance.md`,
  `docs/reviews/v2-wave-3-round-1-fixes.md`, `docs/ARCHITECTURE_V2.md`,
  `docs/adr/0014-planner-state-models.md`, `README.md`, `docs/ROADMAP_V2.md`,
  `docs/THREAT_MODEL.md` and the changed code/tests.
- Targeted: `/opt/homebrew/bin/python3.13 -m unittest tests.test_planner
  tests.test_frontier tests.test_autonomous_engine tests.test_memory_v2
  tests.test_graph_v2 tests.test_proxy tests.test_browser tests.test_tool_manifests
  tests.test_proof_harness tests.test_proof` → `Ran 121 tests in 13.748s`,
  `OK (skipped=1)`, exit 0.
- Inline checks: `_run_parameters` returns the v1 parameter shape for
  `deterministic` and adds `engine: autonomous` for the non-default engine; a
  claim/heartbeat/complete sequence on a fresh frontier leaves a second claim as
  `None` (completed intent is not re-claimed).
- Default `python3` here is 3.9 and cannot import the package; `/opt/homebrew/bin/python3.13`
  was used. The orchestrator's full-suite observation is `Ran 989 tests`,
  `OK (skipped=32)`, exit 0.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Goal/intent/fact state machines and lineage | 8/10 | Legal transitions, evidence-required completion, immutability and tenant filters hold; facts now reject missing/out-of-scope goal/intent and mismatched action scope, and fact+link writes compensate on failure. |
| Frontier leases, fencing, restart safety | 8/10 | Claims/complete/fail/release/heartbeat run in `Store.atomic_change` (`BEGIN IMMEDIATE`); the new 4-process test claims 25 intents exactly once; durable `intent_executions` reuses results on reclaim. Residual crash window before the execution record is documented as Low. |
| Autonomous engine determinism and default path | 8/10 | Two inputs produce different graphs; facts wake the planner; crash/reclaim test does not rerun the handler; deterministic `run_scan` keeps the v1 manifest parameters (`engine` only when non-default) in both normal and denial paths. |
| Embedding-version memory and invalidation | 7/10 | SQLite parity verified by tests; `PgVectorMemoryStore` now writes version/model/dimensions/validity, fails closed on mixed versions, and implements invalidate/reindex/cross-engagement recall with matching migration columns (PG execution is CI-only). |
| Graph anchors and worker trace search | 8/10 | Anchors validate evidence scope; fact nodes/search_trace read `worker` or `actor`, and the engine records both, so engine facts are searchable. |
| Recording proxy receipts and limits | 8/10 | Loopback bind, pinned IP, blocks, redaction, bounded in-memory receipts, persisted container entrypoint, and surfaced blocked-request audit failures are all present; tests cover failing-store 502 behavior. |
| Tool manifests and API intake | 8/10 | Strict argv, opt-in registration, loopback network, missing-binary fail-closed, and runtime sandboxed version probing (`TOOL_VERSION_MISMATCH`) are implemented and tested with fakes. |
| Reversible proof harnesses | 8/10 | Redirect following is disabled; `reflected_canary` is honestly in-band; `proof.harness` flows through `record_proof()` with all two-action/two-actor/rule/asset/finding/cleanup checks; negative tests pass. |
| Browser container and sessions | 7/10 | Session `last_url` is redacted with query hash; driver allows only the initial origin (plus explicit `--allow-origin`/env), aborts cross-origin requests, drops `--no-sandbox`, enables pinned Playwright, and fail-closes on driver error; live Chromium unverified. |
| Test quality and fake-vs-live honesty | 8/10 | New tests exercise cross-process claims, crash/reclaim, proof upgrade, redirect refusal and audit failures; unverified surfaces are labeled in code and docs. |

## 2. Round-1 finding disposition

| ID | Status | Evidence |
|---|---|---|
| A-1 (High) | Fixed | `aegis/store.py:162` `atomic_change`; `aegis/frontier.py:240-297, 350-490` use it; `tests/test_frontier.py::test_multiprocess_claims_are_atomic`; `aegis/planner.py` execution reuse; `tests/test_autonomous_engine.py::test_crash_after_execution_reclaim_does_not_rerun_handler`. |
| A-2 (High) | Fixed | `aegis/findings.py:59` `PROOF_TOOLS = {"proof.lab_demo","proof.harness"}`; all checks at `:778-844` unchanged; `aegis/proof_harnesses.py` resolves `rule_id` from the stored finding; `tests/test_proof.py` positive and negative end-to-end tests. |
| A-3 (Medium) | Fixed (CI-unverified) | `aegis/memory.py` `PgVectorMemoryStore` add/search/invalidate/reindex; `migrations/0003_planner.sql:131-145` additive columns; PG tests skip here. |
| A-4 (Medium) | Fixed | `aegis/planner.py` facts record `worker` and `actor`; `aegis/graph.py:283-284` reads either; graph test with actor provenance passes. |
| A-5 (Medium) | Fixed | `aegis/proof_harnesses.py` `reflected_canary`, in-band wording; docs updated. |
| A-6 (Medium) | Fixed (unverified build) | `deploy/docker/browser/Dockerfile` pinned Playwright install, no `--no-sandbox`; static test asserts it. |
| A-7 (Medium) | Fixed (unverified build) | `deploy/docker/proxy/proxy_entry.py` requires and wires `Store` + `EvidenceStore` env config; test covers missing config and wiring. |
| A-8 (Medium) | Fixed | `aegis/proxy.py` `_blocked_receipt` sets `audit_error`, `_blocked_result` returns 502 with error code; `tests/test_proxy.py::test_blocked_receipt_write_failure_is_surfaced`. |
| A-9 (Medium) | Fixed | `aegis/runner.py:476-482` `_run_parameters`; used at `:926` and `:1177`; inline check shows deterministic output unchanged. |
| A-10..A-13 (Low) | Fixed | Fact scope/action/compensation checks `aegis/planner.py:252-345`; anchor evidence scope `aegis/graph.py:78-91`; explicit transition tests in `tests/test_planner.py`; ADR/collection/migration alignment. |

## 3. Findings

No Blocker, High or Medium findings remain from this critic.

## 4. Low notes (optional; not blocking)

- **L-1 — Crash window between an external side effect and `record_execution`.** `aegis/planner.py` records the handler result right after the handler returns; a hard crash after an external effect but before `record_execution` still re-runs the handler on reclaim. The residual is recorded in `docs/reviews/v2-wave-3-round-1-fixes.md`. Closing it fully needs broker/tool-level idempotency keys for arbitrary external tools.
- **L-2 — `intent_executions` has no dedicated PostgreSQL table in `migrations/0003_planner.sql`.** It is documented in `aegis/models.py`/ADR-0014 and works through the generic document store on SQLite; `PgStore` document support covers it, but there is no typed table like `planner_intents`. Future PG-native planner work should add one.
- **L-3 — External (non-shipped) `BROWSER_DRIVER` implementations are trusted to enforce origin checks.** `SessionManager.browser` validates the initial URL and the shipped driver manifest blocks cross-origin requests; an operator-supplied driver that follows redirects internally would rely on its own scope enforcement.
- **L-4 — PostgreSQL parity remains unverified here.** `PgVectorMemoryStore` version/invalidation/reindex behavior and `migrations/0003_planner.sql` (including `ALTER TABLE memories ALTER COLUMN embedding TYPE vector`) were verified by code inspection only; PG tests skip without `psycopg`/PostgreSQL and run only in CI.

## 5. What was NOT verified

- **PostgreSQL 16 + pgvector.** No server/`psycopg` here; `migrations/0003_planner.sql`, `PgVectorMemoryStore` SQL, and PG parity tests in `tests/test_memory.py` were not executed.
- **Docker / Compose / Kubernetes and container builds.** No Docker daemon; proxy and browser Dockerfiles were checked statically (COPY paths, pinned Playwright, required env) but not built or run.
- **Real Chromium/Playwright.** Browser tests use a fake runner and driver unit helpers; cross-origin route abort and live view behavior are unverified live.
- **External tool binaries (Nuclei, sqlmap, Semgrep, nmap).** Not installed; argv and version probing tested with mocks only.
- **Live OpenAI/Ollama embeddings, Neo4j, GitHub and CI workflows.** Not run; only loopback fakes/injected openers.
- **Full suite in this critic run.** Only the 121 targeted Wave 3 tests were run; the full suite (`989 tests`, `OK (skipped=32)`) was reported by the orchestrator, not re-run by this critic.

## 6. Verdict

**NO FURTHER REQUIRED CHANGES**

Round-1 High and Medium findings are fixed with tests. Remaining Low notes are
residual/optional and do not block Wave 3 closure. Unverified surfaces (PostgreSQL,
Docker images, real browser, external tool binaries, live providers, CI) remain
explicitly labeled as unverified.
