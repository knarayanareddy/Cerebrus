# Cerebrus — AEGIS v2 Wave 3 — Security Architecture Critic — Round 1

Date: 2026-12-30
Scope: V2-07, V2-08, V2-09, V2-10 (uncommitted Wave 3 change on branch
`freebuff/186f5358ba4d2835c4843a04`).
Reviewer: fresh Security Architecture Critic (did not implement this wave).

## Commands run

- `git status --short`, `git diff` for `aegis/policy.py`, `aegis/sessions.py`,
  `aegis/runner.py`, `aegis/remediation.py`, `aegis/supervisor.py`,
  `aegis/worker.py`, `aegis/memory.py`, `aegis/gateway.py`, `aegis/providers.py`,
  `aegis/graph.py`, `aegis/models.py`; read of every new file
  (`aegis/planner.py`, `aegis/frontier.py`, `aegis/proxy.py`,
  `aegis/tool_manifests.py`, `aegis/api_intake.py`, `aegis/proof_harnesses.py`,
  `migrations/0003_planner.sql`, `deploy/docker/{browser,proxy,tools}/**`,
  `docs/ARCHITECTURE_V2.md`, `docs/adr/0014-planner-state-models.md`).
- Targeted: `/opt/homebrew/bin/python3.13 -m unittest tests.test_proxy
  tests.test_browser tests.test_tool_manifests tests.test_proof_harness
  tests.test_planner tests.test_frontier tests.test_autonomous_engine
  tests.test_memory_v2 tests.test_graph_v2` → `Ran 83 tests ... OK`.
- Redirect probe of `aegis.proof_harnesses._HARNESS_SCRIPT` with two loopback
  servers: tool URL on port A returns 302 to a different loopback port B; script
  result was `{"impact_demonstrated": true, ..., "requests_made": 1}` and server
  hits were `[('A', '/probe?callback=AEGISREDIRTEST01'), ('B', '/other')]`.
- Session secret probe: `SessionManager.browser(... url="http://127.0.0.1:8080/page?token=supersecretquery" ...)`
  then `store.get("sessions", session_id)` → session document contains
  `"last_url": "http://127.0.0.1:8080/page?token=supersecretquery"` (token not
  redacted). Evidence metadata has no token; raw evidence in `raw/` has it (allowed).

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Trust boundaries and policy bypass | 8/10 | Planner/facts/memory never mint scope, approvals, findings or trust; every action stays on `ActionBroker.execute` + `policy.evaluate_action`; `proof.harness` is opt-in R3 with strong-approval requirement. |
| Planner/frontier leases, fencing, tenancy | 6/10 | Tenant filters and stale-fence rejection work, but claim atomicity is process-local and retried intents can repeat side effects. |
| Egress, scope, redirects | 6/10 | The recording proxy re-checks redirects and pins resolved IPs, but proof harnesses and the browser driver follow redirects without a scope re-check. |
| Proof gating and approvals | 7/10 | Harness tool requires strong R3 approval and loopback target; it cannot mint `IMPACT_DEMONSTRATED` (fail closed), so the V2-10 end-to-end proof path is not wired yet. |
| Secrets and redaction | 6/10 | Proxy receipts, terminal/python chunks and memory context redact; browser session records persist the raw URL query string. |
| Prompt injection and LLM boundaries | 8/10 | Mentor hook and ChainAST are advisory only; memory context is sanitized and cites provenance; regex sanitization is heuristic and labeled. |
| Multi-tenancy | 8/10 | All new stores/filters are tenant and engagement scoped; facts accept a caller-supplied `action_id`/`intent_id` without scope existence checks. |
| Browser and sandbox isolation | 6/10 | Default scan has no browser dependency; browser fails closed with `BROWSER_UNAVAILABLE`; container manifest exists but is unverified and Chromium runs with `--no-sandbox`. |
| Migration and deployment manifests | 7/10 | `0003_planner.sql` is additive and idempotent; container entrypoints are fail-closed but cannot be executed here. |

## 2. Findings

### SEC3-1 — Medium — Proof harness follows HTTP redirects without egress/scope re-check

- File:line: `aegis/proof_harnesses.py:56` (`urllib.request.build_opener(urllib.request.ProxyHandler({}))`), used by `_status_and_body` at `:72-85` and every harness branch `:93-140`; the only scope checks are on the initial `url` and `control_url` in `_proof_harness_tool` (`:160-200`).
- Evidence: the loopback redirect probe above. A probe URL on an in-scope loopback port returned `302 Location: http://127.0.0.1:<other-port>/other`; the script followed the redirect, requested the other port, and returned `impact_demonstrated: true` from that target.
- Why it matters: `docs/ARCHITECTURE_V2.md` requires "Scope/egress enforced at connection time including redirects and proxy traffic." A target can steer a proof harness to a loopback port or path outside the approved scope, and the harness then reports impact from that out-of-scope response. The OS sandbox `network="loopback"` still allows other loopback ports, so isolation does not close this gap.
- Required fix: disable automatic redirect following in the harness script (custom `HTTPRedirectHandler` that refuses or returns the redirect without requesting it), and/or validate each `Location` through `EgressGuard.check_redirect` with a pinned IP before any follow-up request. Reject the harness run (`PROOF_FAILED` or egress reason code) on a disallowed redirect.
- Acceptance check: add a test with loopback server A (in scope) redirecting to loopback server B on a different, out-of-scope port; the harness must not contact B and must not report impact; a relative in-scope redirect may still work if explicitly allowed.

### SEC3-2 — Medium — Browser session records persist the raw URL query string

- File:line: `aegis/sessions.py:418` (`doc["last_url"] = parsed.url`) in `SessionManager.browser`; session document put at `:419` (`self._put_doc(doc)`), stored in collection `sessions` with tenant/engagement scope. `browser_events` hashes the URL (`:461-470`) and `test_browser.py:55-57` checks only the event document.
- Evidence: the session secret probe above. After a browser run on `http://127.0.0.1:8080/page?token=supersecretquery`, the persisted `sessions` document contains that token in `last_url`. Rule 5 (`AGENTS.md`) and `docs/THREAT_MODEL.md` require no secrets in observations/logs/state outside `raw/`.
- Why it matters: query strings often carry session tokens or API keys. The session store is durable and read back by `history`; a secret in `last_url` survives beyond the raw evidence boundary.
- Required fix: store a redacted URL or only `scheme://host[:port]/path` plus a query hash (same pattern as `aegis/proxy.py` receipts), and return the redacted form from `browser()`. Do not place query values into session documents, chunks or `browser_events`.
- Acceptance check: extend `tests/test_browser.py` so the raw session document from `store.get("sessions", session_id)` does not contain the query token, while the session still records the URL path and a query hash.

### SEC3-3 — Medium — Browser driver follows redirects and is not routed through the recording proxy

- File:line: `deploy/docker/browser/browser_driver.py:38` (`page.goto(url, wait_until="domcontentloaded")` with default redirect following), `aegis/sessions.py:315-380` (only `parse_url` on the initial URL; no egress check inside `SessionManager.browser`; scope is assumed from the pre-action policy check).
- Evidence: reading `browser_driver.py` and `sessions.py`. The driver gets only `action` and the final URL; it has no egress guard, no recording proxy configuration, and no redirect refusal. Under `network="loopback"` a redirect to a different loopback port would be followed.
- Why it matters: same contract clause as SEC3-1 ("including redirects and proxy traffic"). The browser path can contact a loopback port outside the approved scope, and no redacted per-request receipt is written for the browser traffic.
- Required fix: either disable redirects in the driver (or return the last allowed URL and refuse a redirect to a different origin), and/or route browser traffic through the recording proxy with an egress check on each navigation. Enforce an allowlist of origins/ports derived from the policy decision inside the driver or session wrapper.
- Acceptance check: a driver/session test with a loopback redirect to another port proves the browser path refuses the out-of-scope redirect; when routed through the proxy, receipts are written with redaction. Live Chromium execution remains labeled unverified.

### SEC3-4 — High — Intent claim/fencing is process-local; retries can duplicate side effects

- File:line: `aegis/frontier.py:26` (`_FRONTIER_LOCK = threading.RLock()`), `aegis/frontier.py:244-289` (`claim` does read-modify-write through `store.list`/`store.put` under the thread lock), `aegis/planner.py:735-790` (`run()` claims, executes the handler/action, then calls `frontier.complete`; on handler failure or expired lease another worker can reclaim the intent and execute the handler again).
- Evidence: code reading. The lock is a process-global `threading.RLock`, not a store transaction or database lock. Two worker processes sharing PostgreSQL (the documented worker deployment) can both read an intent as `PENDING`, both write `CLAIMED` with the same `fence_token`, and both execute the action before one fails `complete` with `STALE_FENCE`. On a kill after action execution and before `complete`, lease expiry lets a second worker reclaim the intent (`attempts+1`, `fence_token+1`) and run the same action again. There is no intent/fence-scoped idempotency key passed to `ActionBroker.execute`.
- Why it matters: `docs/ROADMAP_V2.md` V2-08 acceptance includes "kill/restart resumes without duplicate side effects or lost lineage." A duplicate R2/R3 action can repeat a state-changing request against the target. Stale owners cannot commit state, but the side effect already happened.
- Required fix: make claim and completion atomic at the store layer (conditional update / `SELECT ... FOR UPDATE` / compare-and-set on `status` and `fence_token` in PostgreSQL; SQLite transaction with `BEGIN IMMEDIATE`), and bind an idempotency key to `(intent_id, fence_token)` or make action execution idempotent for replayed intents so a reclaimed intent does not repeat an executed side effect.
- Acceptance check: add a concurrency test with two independent workers/processes claiming the same intent: exactly one claim wins and the other sees `None`/stale; a crash-after-execution simulation shows no duplicate side effect on reclaim, or the second attempt is rejected because the action idempotency record already exists.

### SEC3-5 — Low — Fact lineage strings (`action_id`, `intent_id`) are caller-supplied without scope checks

- File:line: `aegis/planner.py:253-255` (`intent_id` and `action_id` only checked non-empty), `:258-299` (only `evidence_refs` are validated with `_validate_evidence` and written as `evidence_links`).
- Evidence: code reading. `FactStore.record` accepts any non-empty `action_id` and `intent_id`, including ids that do not exist or belong to another tenant/engagement. `aegis/broker.py:207` persists actions, so a scope check is feasible; `tests/test_autonomous_engine.py:120-131` records a fact with `action_id="act_recon"` without an action document.
- Why it matters: facts never mint trust, so this is not a policy bypass, but provenance claims ("fact X came from intent Y and action Z") can be fabricated in durable state. The read model `trace()` then shows unverified lineage.
- Required fix: verify `intent_id` exists in the same tenant/engagement (or is an explicit planner-internal marker) and, when an `actions` document exists for `action_id`, verify its tenant/engagement and tool match the intent. Update the tests to create real broker/action records rather than weakening the check.
- Acceptance check: a fact with an intent id from another tenant or a non-existent intent is rejected (`INTENT_NOT_FOUND` / scope error); a fact with a mismatched action scope is rejected.

### SEC3-6 — Low — Recording proxy sidecar buffer is unbounded and container entrypoint writes no durable receipts

- File:line: `aegis/proxy.py:139` (`self.receipts: list[dict] = []`), `:226` (`self.receipts.append(receipt)`), `deploy/docker/proxy/proxy_entry.py:26` (`RecordingProxy(guard, engagement_id=...)` without `store=` or `evidence_store=`).
- Evidence: code reading. In the library path with `store`/`evidence_store`, receipts go to `EvidenceStore` and `proxy_receipts`. In the shipped container entrypoint neither is passed, so receipts exist only in the in-memory list, which grows without bound over the container lifetime.
- Why it matters: the container mode claimed as the "recording" proxy does not persist receipts, and a long-running sidecar can exhaust memory under traffic.
- Required fix: bound the in-memory list (for example keep a capped deque or count only), and make `proxy_entry.py` require or configure a store/evidence path (fail closed if unset, like `AEGIS_PROXY_SCOPE_INCLUDE`), or clearly document that the container is not the durable recording path.
- Acceptance check: a test confirms the in-memory list is bounded when no store is configured; entrypoint validation fails closed when no durable store is configured (if made required).

### SEC3-7 — Low — `proof.harness` cannot yet complete `IMPACT_DEMONSTRATED`; `oob_canary` is an in-band echo check

- File:line: `aegis/proof_harnesses.py:18-21` (docstring says wiring into `findings.py` is a follow-up), `aegis/findings.py:776-787` (`record_proof` accepts proof evidence only from `proof.lab_demo`), `aegis/proof_harnesses.py:115-130` (`oob_canary` checks that the canary is echoed in the HTTP response body, not an out-of-band callback).
- Evidence: code reading and `tests/test_proof_harness.py` (tool-level tests only; no `record_proof` test with harness evidence).
- Why it matters: fail-closed behavior is correct (no trust bypass), but the V2-10 acceptance ("reversible harnesses gated by strong R3 approvals + two-actor `record_proof()`") is not met end to end, and the name `oob_canary` suggests an out-of-band oracle that is not implemented.
- Required fix: either wire `proof.harness` evidence into `record_proof` with the same two-actor/two-action/cleanup/independent-verifier checks as `proof.lab_demo` (adding the harness tool to the trusted allowlist in `findings.py` with tests), or keep it explicitly labeled as an advisory probe and rename/document `oob_canary` accordingly.
- Acceptance check: if wired, a two-actor test with harness evidence upgrades a `VALIDATED` finding only when all trusted checks pass and rejects one-actor, same-action or non-destroyed cleanup cases; if not wired, docs/tracker record the cap.

### SEC3-8 — Low — Chromium runs with `--no-sandbox` inside the "hardened" browser image

- File:line: `deploy/docker/browser/browser_driver.py:34` (`args=["--no-sandbox", ...]`), `deploy/docker/browser/Dockerfile:1-2` ("Hardened browser driver image manifest").
- Evidence: code reading. The image runs as non-root `aegis` with live view disabled by default, but disables Chromium's own sandbox.
- Why it matters: the container is the isolation boundary for the browser; `--no-sandbox` is a known hardening reduction if another container escape or renderer exploit occurs. The image is unverified here, so actual runtime posture is unknown.
- Required fix: remove `--no-sandbox` where the container allows user namespaces/seccomp for Chromium, or document the required container flags and residual risk in the threat model. Keep the "unverified" label until the image is built and run in CI.
- Acceptance check: the Dockerfile/driver documents the sandbox decision; CI image build and a smoke run with a loopback page pass without `--no-sandbox` (or the residual risk is documented in `docs/THREAT_MODEL.md`).

### SEC3-9 — Low — Memory search with omitted `engagement_id` spans all engagements in the tenant

- File:line: `aegis/memory.py:303-325` (`engagement_id: str | None = None`; when `allow_cross_engagement` is false, `store.list("memories", tenant_id=tenant_id, engagement_id=engagement_id)` is called with `None`).
- Evidence: code reading. Passing `allow_cross_engagement=False` but omitting `engagement_id` returns memories from every engagement of the tenant, which contradicts a strict "cross-engagement recall is opt-in" reading.
- Why it matters: a caller that forgets `engagement_id` silently gets cross-engagement context inside the tenant, though still tenant-scoped.
- Required fix: make `engagement_id` required for strict search (or treat omitted `engagement_id` as strict error/empty when cross-engagement is false), and keep the explicit opt-in flag for cross-engagement recall. Update tests that rely on omitted engagement.
- Acceptance check: `search(tenant_id=..., query=...)` without `engagement_id` and without `allow_cross_engagement=True` does not return memories from other engagements; the opt-in path does.

## 3. What was NOT verified

- **Docker / Compose / container builds and runs**: proxy and browser container images were not built or run (no Docker here). `deploy/docker/proxy/proxy_entry.py` and `deploy/docker/browser/browser_driver.py` are unverified at runtime.
- **Live browser / Chromium / Playwright**: absent here; browser tests use a fake runner and inspect the Dockerfile text only.
- **PostgreSQL 16 + pgvector**: no server or `psycopg`; `migrations/0003_planner.sql` and PostgreSQL-backed planner/proxy/browser tables were not executed. SQLite document store tests only.
- **Live model providers**: OpenAI/Ollama embedding providers were not called against live services; only injected openers/fakes.
- **Live Neo4j / GitHub / CI workflows**: not run here.
- **External tool binaries**: Nuclei, sqlmap, Semgrep and nmap are not installed; tests use a fake binary and runner. Real sandbox `network="loopback"` enforcement under unshare was not exercised on this host (darwin).
- **Full suite**: not re-run by this critic; the orchestrator reported `Ran 969 tests ... OK (skipped=32)` with `/opt/homebrew/bin/python3.13`. This critic ran the 83 targeted Wave 3 tests, all OK.

## 4. Verdict

**CHANGES REQUIRED** — Fix SEC3-1, SEC3-2, SEC3-3 and SEC3-4 before closure; SEC3-5 through SEC3-9 are Low notes that should be fixed or explicitly recorded as residual risks.
