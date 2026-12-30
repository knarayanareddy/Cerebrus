# Cerebrus — AEGIS v2 Wave 3 — Security Architecture Critic — Round 2

Date: 2026-12-30
Scope: V2-07, V2-08, V2-09, V2-10 (uncommitted Wave 3 working tree on branch
`freebuff/186f5358ba4d2835c4843a04`).
Reviewer: fresh Security Architecture Critic (did not implement or fix this wave).

## Commands run

- Read `docs/reviews/v2-wave-3-round-1-security.md`,
  `docs/reviews/v2-wave-3-round-1-fixes.md`, `docs/ARCHITECTURE_V2.md`,
  `docs/adr/0014-planner-state-models.md`, `docs/THREAT_MODEL.md` and `AGENTS.md`.
- Read the changed/new code and tests: `aegis/store.py` (`atomic_change`),
  `aegis/frontier.py` (`_atomic_change`, `claim`, `load_execution`,
  `record_execution`), `aegis/planner.py` (engine fact/execution wiring),
  `aegis/proof_harnesses.py`, `aegis/findings.py` (`PROOF_TOOLS`,
  `record_proof`), `aegis/tool_manifests.py` (`_probe_version`,
  `_verify_version`), `aegis/proxy.py`, `aegis/sessions.py` (browser),
  `deploy/docker/proxy/**`, `deploy/docker/browser/**`, `deploy/docker/tools/**`,
  `aegis/models.py` (`COLLECTIONS`), `migrations/0003_planner.sql`.
- Targeted: `/opt/homebrew/bin/python3.13 -m unittest tests.test_proxy
  tests.test_browser tests.test_proof_harness tests.test_frontier
  tests.test_autonomous_engine tests.test_planner tests.test_memory_v2
  tests.test_graph_v2 tests.test_tool_manifests tests.test_proof`
  → `Ran 121 tests in 14.638s`, `OK (skipped=1)`.
- Full: `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
  → `Ran 989 tests in 61.556s`, `OK (skipped=32)`, exit 0; no `__pycache__` was
  left in `deploy/`.
- Redirect/redaction probe: loopback target returning `302 Location:
  http://127.0.0.1:<port>/ok?token=supersecretquery` through `RecordingProxy`
  with `store`/`evidence_store`; receipt contained `"location":
  "http://127.0.0.1:<port>/ok?token=[REDACTED]"` and `supersecretquery` was not
  found anywhere in the stored receipts.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Trust boundaries and policy bypass | 8/10 | Planner/facts/memory stay advisory; actions remain on `ActionBroker.execute` + `policy.evaluate_action`; `proof.harness` allowlist keeps every trusted check. |
| Planner/frontier leases, fencing, tenancy | 8/10 | `Store.atomic_change` (`BEGIN IMMEDIATE`) makes claim/add/complete/fail/release atomic across processes; fence checks run in the transaction; `intent_executions` prevents duplicate handler execution on reclaim. |
| Egress, scope, redirects | 8/10 | Recording proxy re-checks requests and redirects and pins resolved IPs; harness disables redirect following and rejects non-2xx impact; browser driver refuses cross-origin navigation/redirects. |
| Proof gating and approvals | 8/10 | `proof.harness` is accepted by `record_proof()` with the unchanged two-action/two-actor/cleanup/rule/asset/finding checks; unsupported classes still fail closed. |
| Secrets and redaction | 8/10 | Proxy query/body/header redaction (including redirect `Location` values) holds; browser session URLs store path + query hash; harness is in-band reflected canary with honest wording. |
| Prompt injection and LLM boundaries | 8/10 | Mentor/ChainAST/memory remain advisory; strict engagement scoping no longer spans the tenant when `engagement_id` is omitted. |
| Multi-tenancy | 8/10 | New stores/filters remain tenant and engagement scoped; fact lineage validates goal/intent/action scope; anchors validate evidence scope. |
| Browser and sandbox isolation | 7/10 | Draft Dockerfile pins Playwright/Chromium, drops `--no-sandbox` and changes the "hardened" claim; real Chromium and the image remain unverified here. |
| Migration and deployment manifests | 7/10 | `0003_planner.sql` is additive/idempotent with aligned receipt columns and memory version columns; entrypoint requires durable scope/store/evidence config and fails closed; images unbuilt here. |

## 2. Round-1 finding disposition

| ID | Status | Evidence |
|---|---|---|
| SEC3-1 (Medium) | Fixed | `aegis/proof_harnesses.py:57-61`: `_NoRedirect.redirect_request` returns `None`, so the harness opener refuses redirects and `_status_and_body` returns the 3xx status; impact requires 2xx. `tests/test_proof_harness.py` cross-port redirect test asserts the other port is not contacted. |
| SEC3-2 (Medium) | Fixed | `aegis/sessions.py:442`: session docs store redacted `last_url` and `last_url_query_sha256`; `tests/test_browser.py` asserts the raw session doc has no query token while path and hash remain. |
| SEC3-3 (Medium) | Fixed | `deploy/docker/browser/browser_driver.py:45-90,113-135`: allowed origins parsed from initial URL/`--allow-origin`/env, Playwright route aborts non-allowed requests with `BROWSER_REDIRECT_BLOCKED`; `aegis/sessions.py` fails closed on driver error/non-zero exit; tests cover cross-port refusal. Live Chromium unverified. |
| SEC3-4 / A-1 (High) | Fixed | `aegis/store.py:162-211` (`atomic_change` under `BEGIN IMMEDIATE`); `aegis/frontier.py:144-226,295,363,424,444,486` use it for claim/add_intent/heartbeat/complete/fail/release + execution records. Tests: `test_multiprocess_claims_are_atomic` (4 processes, 25 intents, each claimed once) and `test_crash_after_execution_reclaim_does_not_rerun_handler`. |
| SEC3-5 (Low) / A-10 | Fixed | `FactStore.record` requires goal/intent in the same tenant/engagement, validates action scope/tool when an `actions` document exists, normalizes time/version, and compensates failed link writes. |
| SEC3-6 (Low) / A-7 / PROD-5 | Fixed | `deploy/docker/proxy/proxy_entry.py:18-62` requires scope/store/evidence/tenant/engagement env and builds `Store`/`EvidenceStore`; `aegis/proxy.py:109-140,232-233` bounds in-memory receipts (`max_in_memory_receipts`). Entrypoint config/wiring and bounded-list tests pass. |
| SEC3-7 / A-2 (High) / A-5 | Fixed | `aegis/findings.py:59,781` adds `proof.harness` to `PROOF_TOOLS` with all trusted checks intact; harness resolves `rule_id` from the stored finding in scope and emits it; `reflected_canary` replaces the OOB claim; `tests/test_proof.py` covers end-to-end upgrade and single-actor/mismatched-rule rejection. |
| SEC3-8 (Low) / A-6 / PROD-4 | Fixed | `deploy/docker/browser/Dockerfile:24` enables pinned `playwright==1.49.0` + Chromium install; `browser_driver.py:110` launches without `--no-sandbox`; Dockerfile header says draft/unverified; missing Playwright exits 3. |
| SEC3-9 (Low) | Fixed | `aegis/memory.py:324-330` (SQLite) and `:674-679` (PG) strict search maps omitted `engagement_id` to the empty bucket unless `allow_cross_engagement=True`; omitted-engagement test passes. |
| SEC3-1..9 re-check | Pass | No round-1 security regression found in the targeted and full test runs. |

## 3. Findings

No Blocker, High or Medium findings.

## 4. Low notes (optional; not blocking)

- **L-1 — `intent_executions` stores the handler result without redaction or size cap.**
  `aegis/frontier.py:189-211` persists `result` verbatim in the `intent_executions`
  document. Built-in/default handlers return only ids and summaries, and this is
  internal store state (not a report/log/prompt), but a custom handler could put
  sensitive or large data there. Consider redacting and capping the stored result in
  a later wave.
- **L-2 — `Frontier.record_execution` does not require the intent document to exist
  in scope.** It writes an execution record for any non-empty `intent_id` with the
  supplied tenant/engagement; it is an internal engine method and mints no trust, so
  this is informational only.
- **L-3 — Version probe uses a substring match.** `aegis/tool_manifests.py:176-205`
  checks that `pinned_version` appears in the version-flag output (for example
  `7.95` would also match `7.950`). Add a boundary-aware comparison if tool version
  strings prove ambiguous.
- **L-4 — Docker images, real browser and PostgreSQL migration 0003 remain
  unverified here.** Keep the existing labels.

## 5. What was NOT verified

- **Docker / Compose / Kubernetes:** no Docker daemon or cluster here; proxy and
  browser images were not built or run, and `deploy/README.md` build commands were
  not executed.
- **Live browser / Chromium / Playwright:** absent; browser tests use fakes and
  static Dockerfile checks. Real cross-origin redirect handling in Playwright is
  unverified.
- **PostgreSQL 16 + pgvector:** no server or `psycopg`; `migrations/0003_planner.sql`,
  atomic SQL equivalence for PostgreSQL-backed planner state, and
  `PgVectorMemoryStore` parity tests skip here and need the CI PostgreSQL job.
- **Live model providers / Neo4j / GitHub:** not called; embedding providers and
  integrations use injected openers/fakes.
- **External tool binaries (Nuclei, sqlmap, Semgrep, nmap):** not installed; manifest
  argv/version/sandbox paths were tested with mocks only.
- **Proof harness real sandbox execution:** `_HARNESS_SCRIPT` and tool tests use
  loopback servers/mocked runners; full `run_sandboxed` with the harness was not
  exercised on this host.
- **CI / release workflows:** GitHub Actions runs were not executed here.

## 6. Verdict

**NO FURTHER REQUIRED CHANGES**
