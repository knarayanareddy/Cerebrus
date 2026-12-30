# Wave 3 (V2-07..V2-10) — Round 1 Correctness & Assurance Review

Date: 2026-12-30
Reviewer: Fresh Correctness & Assurance Critic (did not implement Wave 3)
Scope: uncommitted Wave 3 working tree (`aegis/planner.py`, `aegis/frontier.py`,
`aegis/memory.py`, `aegis/gateway.py`, `aegis/providers.py`, `aegis/graph.py`,
`aegis/proxy.py`, `aegis/tool_manifests.py`, `aegis/api_intake.py`,
`aegis/proof_harnesses.py`, `aegis/runner.py`, `aegis/supervisor.py`,
`aegis/remediation.py`, `aegis/sessions.py`, `aegis/policy.py`, `aegis/worker.py`,
`aegis/models.py`, `migrations/0003_planner.sql`, `deploy/docker/**`, and new tests).

Commands run:
- `git status --short`, `git diff`, reads of the files listed above.
- Targeted: `/opt/homebrew/bin/python3.13 -m unittest tests.test_planner tests.test_frontier tests.test_autonomous_engine tests.test_memory_v2 tests.test_graph_v2 tests.test_proxy tests.test_browser tests.test_tool_manifests tests.test_proof_harness`
  -> `Ran 83 tests in 9.658s`, `OK`, exit 0.
- Full: `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
  -> `Ran 969 tests in 55.980s`, `OK (skipped=32)`, exit 0.
  (The default `python3` here is 3.9 and cannot import the code; 3.13 was used.)
- Multi-process frontier reproduction (inline script, 6 processes x 80 intents x 5
  rounds, SQLite `Store` in a temp dir): duplicate claims in every round;
  `round 0: claimed=136 unique=80 dups=56`, total `TOTAL_DUPS 254`.
- Worker trace reproduction (inline script): autonomous-fact provenance shape
  `{"actor": "worker-1"}` + `GraphRepository.search_trace(..., worker="worker-1")`
  -> `worker search results: []`.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Goal/intent/fact state machines and lineage | 7/10 | Legal transitions, evidence-required completion, immutability and tenant filters are solid; intent existence and atomic link writes are not checked. |
| Frontier leases, fencing, restart safety | 5/10 | Single-process thread fencing works, but claims are not atomic across worker processes; duplicates reproduced. |
| Autonomous engine determinism and default path | 6/10 | Engine tests are strong for one process and the deterministic path is covered, but the default run-manifest output changed and engine facts are invisible to worker trace search. |
| Embedding-version memory and invalidation | 6/10 | SQLite store fails closed on mixed versions, reindexes explicitly and invalidates tenant-scoped; `PgVectorMemoryStore` was not updated. |
| Graph anchors and worker trace search | 7/10 | Deterministic, redacted, tenant-scoped; worker search misses engine-created facts and anchors accept unvalidated evidence ids. |
| Recording proxy receipts and limits | 7/10 | Loopback bind, pinned IP, blocks, redaction and size caps are good; container entrypoint does not persist receipts and blocked-receipt write failures are swallowed. |
| Tool manifests and API intake | 8/10 | Strict argv, opt-in registration, loopback network and fail-closed missing binary are good; real binaries and sandbox runs are not tested here. |
| Reversible proof harnesses | 4/10 | Policy gating is good, but harness evidence cannot pass `record_proof()` and `oob_canary` is not out-of-band. |
| Browser container and sessions | 6/10 | Session fail-closed and scoping are good; the browser Dockerfile does not install Playwright, so the driver image cannot work. |
| Test quality and fake-vs-live honesty | 7/10 | New tests cover most contracts and label fakes; one transition test is misplaced and no cross-process or live tests exist. |

## 2. Findings

### A-1 — High — Frontier claims are not atomic across processes (duplicate side effects)
- **Location:** `aegis/frontier.py:26` (`_FRONTIER_LOCK = threading.RLock()`), `aegis/frontier.py:244-305` (`claim` read-check-write), `aegis/frontier.py:150-202` (`add_intent` check-then-put).
- **Evidence:** `_FRONTIER_LOCK` is process-local. `claim()` reads `_list()`, chooses a doc, and `_put()`s it; `Store.put` locks only the individual write. A 6-process claim script against one SQLite DB produced `claimed=136 unique=80 dups=56` in the first round and `TOTAL_DUPS 254` over 5 rounds. The thread test (`tests/test_frontier.py:test_concurrent_claims_return_unique_intents`) only covers one process. `add_intent` also checks existence/dependencies outside any cross-process lock.
- **Why it matters:** V2-07/V2-08 require concurrent workers to claim independent intents and restart without duplicate side effects. Worker processes (`aegis/worker.py`, `run_scan`) share a store, so two workers can claim the same intent with the same `fence_token`, run it twice, and both commit facts/evidence.
- **Required fix:** Make the claim a single store-level atomic operation (for example a conditional SQLite `BEGIN IMMEDIATE` transaction / `UPDATE ... WHERE status='PENDING' OR (status IN ('CLAIMED','RUNNING') AND lease_expires_at <= ?)` with `RETURNING`, or an equivalent store primitive used by both SQLite and PostgreSQL), and use the same primitive for dependency-checked `add_intent`. Keep the in-process lock only as an optimization.
- **Acceptance check:** A new multi-process test (two or more processes sharing one DB, N intents) shows each intent claimed exactly once, attempts incremented once, and no duplicate `fence_token` claims. Add the same atomic predicate to the PostgreSQL path when wired.

### A-2 — High — `proof.harness` results cannot reach `IMPACT_DEMONSTRATED` through `record_proof()`
- **Location:** `aegis/findings.py:711-830` (proof artifact filter at `:779`: `if str(source.get("tool") or "") == "proof.lab_demo"`), `aegis/proof_harnesses.py:20-22` (module note says wiring into `findings.py` is a follow-up), `aegis/proof_harnesses.py:228-246` (returned payload has no `rule_id`).
- **Evidence:** `record_proof()` accepts only `proof.lab_demo` artifacts and requires `payload["rule_id"] == expected_rule`, `asset`, `finding_id`, `impact_demonstrated: true`, `cleanup == "sandbox_destroyed"`, two distinct actions and actors. The harness returns `finding_id` and `asset` but no `rule_id`, and no test runs harness evidence through `record_proof()`. The only proof tests use `proof.lab_demo` (`tests/test_proof.py`).
- **Why it matters:** V2-10 requires reversible capability-scoped harnesses "gated by strong R3 approvals + two-actor `record_proof()`". As shipped, a harness can report `IMPACT_DEMONSTRATED` in its tool output but cannot upgrade any finding; the trusted proof path silently rejects it. This is a feature gap and a divergence between the roadmap/contract and implementation.
- **Required fix:** Include `rule_id` in the harness output (from the existing finding/rule, validated against the finding at `record_proof` time), add `proof.harness` to the trusted proof-artifact allowlist in `findings.py` while keeping every existing rule/asset/finding/cleanup/two-actor check, and add an end-to-end test that records two independent harness actions/actors and upgrades a `VALIDATED` finding. Do not weaken the trusted checks.
- **Acceptance check:** A test using the real `FindingService.record_proof()` plus two harness evidence artifacts with distinct actions and actors upgrades the finding to `IMPACT_DEMONSTRATED`; a single-actor or mismatched-rule artifact still fails closed.

### A-3 — Medium — `PgVectorMemoryStore` lacks all V2-09 versioning/invalidation changes
- **Location:** `aegis/memory.py:506-660` (`PgVectorMemoryStore`); `migrations/0001_init.sql:108-121` (`memories` has `embedding vector(64)`, no version/model/dimensions/validity columns); `migrations/0003_planner.sql` does not alter `memories`.
- **Evidence:** `PgVectorMemoryStore.add()` returns hardcoded `LEGACY_EMBEDDING_VERSION` / `DEFAULT_EMBEDDING_MODEL` / `EMBEDDING_DIM` (`:577`) and inserts only embedding bytes; `search()` has no embedding-version check, no `invalidate()`, no `reindex()`, and no `allow_cross_engagement`/`expected_embedding_version` support. The new tests exercise only `SQLiteMemoryStore`. `tests/test_memory.py:PgVectorMemoryStoreTests` skips here without PostgreSQL/`psycopg`.
- **Why it matters:** The V2-09 contract says every memory record stores `embedding_version`, `embedding_model`, `dimensions`, and mixed-version search must fail closed. The optional PostgreSQL adapter silently accepts mixed providers/models (or fails with a raw vector-dimension error) and cannot invalidate or reindex. This violates parity between adapters and the "fail closed" rule.
- **Required fix:** Add `embedding_version`, `embedding_model`, `dimensions`, and `validity` columns in a migration (or an additive migration `0004` if `0003` is considered fixed), populate them in `PgVectorMemoryStore.add()`, fail closed with `EMBEDDING_VERSION_MISMATCH` on mixed vectors, and implement `invalidate`/`reindex`/opt-in cross-engagement parity. If deferring, record an explicit documented cap and keep the PG adapter unavailable for versioned memory use.
- **Acceptance check:** PostgreSQL tests (run in CI where the DB exists) prove add/search version mismatch rejection, tenant-scoped invalidation, explicit reindex and opt-in cross-engagement; SQLite and PG result shapes match.

### A-4 — Medium — Worker trace search misses autonomous-engine facts
- **Location:** `aegis/planner.py:683-688` (fact provenance uses `"actor": worker_id`), `aegis/graph.py:274` (fact node `worker` reads `provenance.get("worker", "")`), `aegis/graph.py:368-445` (`search_trace(worker=...)` filters facts on that attribute).
- **Evidence:** Inline reproduction: fact provenance `{"actor": "worker-1", "tool": "x"}` followed by `search_trace("e", tenant_id="t", worker="worker-1")` returned `[]`. `tests/test_graph_v2.py` uses a fixture with `provenance: {"worker": "worker-1"}`, so the test does not exercise the real engine shape.
- **Why it matters:** V2-09 requires worker trace search by worker/action/intent/fact. Facts produced by the autonomous engine cannot be found by worker, and the graph fact node `worker` attribute is empty for real runs. Operators cannot trace which worker produced a fact.
- **Required fix:** Normalize the provenance key (for example have the engine write `"worker": worker_id` or have the graph read `provenance.get("worker") or provenance.get("actor")`), and add a test that runs `AutonomousEngine` (or `_record_action_facts`) and then finds the fact via `search_trace(worker=...)`.
- **Acceptance check:** `search_trace(worker=engine.worker_id)` returns the facts recorded by the engine; graph fact node has the worker attribute.

### A-5 — Medium — `oob_canary` is not out-of-band
- **Location:** `aegis/proof_harnesses.py:9-10` (docstring says out-of-band canary), `aegis/proof_harnesses.py:116-124` (`oob_canary` branch).
- **Evidence:** The branch only appends `?callback=<canary>` to the target URL and checks whether the canary appears in the same HTTP response body (`echoed = status < 400 and canary in text`). There is no callback listener, alternate host, DNS token or out-of-band channel. It proves reflection, not out-of-band interaction.
- **Why it matters:** The roadmap promises an "OOB canary" harness. Calling an in-band reflection check OOB overstates capability and can produce misleading proof labels/observations (`canary_callback_echoed`).
- **Required fix:** Either implement a real out-of-band canary path (for example a loopback callback receiver inside the sandbox/network namespace and a unique token the target must call back, with a bounded wait) or rename/reclassify the harness as reflected-canary and remove the OOB claim from docs/roadmap for this wave. Do not report OOB proof from an echo-only check.
- **Acceptance check:** An OOB test demonstrates a callback received out of band (or the harness is renamed and the contract/README/roadmap record the cap explicitly).

### A-6 — Medium — Browser driver image cannot run its protocol
- **Location:** `deploy/docker/browser/Dockerfile:19` (`# RUN pip install --no-cache-dir playwright==1.49.0 && playwright install --with-deps chromium` is commented out), `deploy/docker/browser/browser_driver.py` (returns error 3 when `playwright` is missing).
- **Evidence:** The Dockerfile never installs Playwright or Chromium. `browser_driver.py` imports `playwright.sync_api` and prints `{"error": "playwright is not installed in this image"}` with exit code 3 if absent. `tests/test_browser.py` only checks that the Dockerfile/driver files exist and contain strings; it does not build or run them.
- **Why it matters:** V2-10 asks for a hardened browser driver container manifest implementing the `BROWSER_DRIVER` protocol. As written, even a successful image build produces a driver that always fails; the container manifest is not a usable driver. (Docker build/run is unverified here, but the commented install line is a direct code defect.)
- **Required fix:** Enable a pinned, verified Playwright/Chromium install step (with version pin and CI build) and add a loopback smoke check for the driver protocol in CI; keep live view disabled by default. If the image is intentionally a placeholder, label it as a cap and do not count the browser container item as complete.
- **Acceptance check:** CI builds the image and runs `browser_driver.py text <loopback-url>` returning `{"text": ...}`; a missing Playwright path remains fail-closed.

### A-7 — Medium — Proxy container entrypoint never persists receipts
- **Location:** `deploy/docker/proxy/proxy_entry.py:26` (`RecordingProxy(guard, engagement_id=...)` without `store`/`evidence_store`), `aegis/proxy.py:190-230` (`_write_receipt` only persists when `evidence_store`/`store` are supplied).
- **Evidence:** The entrypoint constructs `RecordingProxy` with only the guard and engagement id. With `store=None` and `evidence_store=None`, `_write_receipt()` only appends to the in-memory `self.receipts` list; no `EvidenceStore` artifact and no `proxy_receipts` document are written. The library-level tests pass because they inject both.
- **Why it matters:** V2-10 requires the recording proxy to write redacted receipts to `EvidenceStore` and the `proxy_receipts` collection. The provided container path records nothing durable, so a deployed sidecar would lose all receipts on restart and produce no evidence. (Container execution is unverified here, but the wiring is visibly absent.)
- **Required fix:** Wire an `EvidenceStore`/`Store` (or a persistence adapter configured from environment variables) into the entrypoint, fail closed when receipt persistence is requested but unavailable, and add a test that the entrypoint path persists receipts (or documents it as a cap).
- **Acceptance check:** Starting the proxy via the entrypoint configuration and making one allowed/one blocked request writes two receipts visible in the configured store/evidence path; with no store configured the behavior is explicit and labeled.

### A-8 — Medium — Blocked-request receipt write failures are swallowed
- **Location:** `aegis/proxy.py:342-357` (`_blocked_receipt` wraps `_write_receipt` in `try/except ProxyError: pass`).
- **Evidence:** For denied/malformed/oversized requests, `_blocked_receipt` returns the 403/400/413 response even if `_write_receipt` raises `EVIDENCE_WRITE_FAILED`/`RECEIPT_WRITE_FAILED`. The request is denied (good), but the required denial receipt is lost and the caller cannot distinguish an audit-write failure. By contrast the allowed path (`aegis/proxy.py:327-336`) fails closed to a 502 when the receipt cannot be written.
- **Why it matters:** AGENTS.md rule 3 requires audit-write failures to error, never silently pass. The V2-10 contract says denied requests are "blocked and recorded". Silently losing denial receipts makes the audit trail incomplete and hides storage failures.
- **Required fix:** Surface `EVIDENCE_WRITE_FAILED`/`RECEIPT_WRITE_FAILED` on blocked requests (return a 5xx/error body or raise), or add an explicit failure marker with a tested error path; do not silently pass.
- **Acceptance check:** A test injects a failing evidence/receipt store on a blocked request and asserts the error code is returned/logged and the failure is observable, while forwarding remains denied.

### A-9 — Medium — Default deterministic run manifest output changed
- **Location:** `aegis/runner.py:1168` (`parameters = {..., "engine": engine}` is used for every run; `aegis/runner.py:602` writes `parameters` into the run manifest); contrast with the denial/immediate path at `aegis/runner.py:917` which still writes parameters without `engine`.
- **Evidence:** `run_scan(..., engine="deterministic")` now includes `"engine": "deterministic"` in the signed/recorded run manifest parameters. V2-08 says "default `deterministic`; default path behavior and outputs must not change". The two manifest construction sites now disagree (one includes `engine`, one does not).
- **Why it matters:** Deterministic runs are the zero-LLM CI baseline and manifests are part of the run output/evidence chain; an unconditional new key changes hashes/comparisons and can break consumers or reproducibility checks that expect the v1 manifest shape.
- **Required fix:** Include `engine` only when it is non-default (or update the contract/ADR and both manifest sites intentionally, with a test that pins the default manifest shape). Align both `:917` and `:1168`.
- **Acceptance check:** A deterministic run manifest has the v1 parameters shape (or an explicitly documented additive key in both paths), and the autonomous test still sees `engine: "autonomous"`.

### A-10 — Low — Fact lineage accepts unvalidated intent/goal references and is not atomic
- **Location:** `aegis/planner.py:250-345` (`FactStore.record`), specifically the `intent_id`/`goal_id` handling and the `store.put("facts")` followed by per-ref `store.put("evidence_links")` loop at `:318-330`.
- **Evidence:** `record()` checks non-empty `intent_id`/`goal_id` and evidence existence, but never checks that the intent exists in the same tenant/engagement or that `goal_id` exists; a fact can be attached to a nonexistent goal or another scope's intent id. Fact and evidence-link writes are separate puts; a crash/failure between them leaves a fact without complete links. `created_at`/`schema_version` are taken from caller input (`:291-293`).
- **Why it matters:** The goal→intent→fact→evidence trace can include dangling references, weakening lineage guarantees V2-07 is meant to provide.
- **Required fix:** Validate intent/goal existence and scope for facts (or explicitly document that facts may precede goal/intent documents), write links with the fact in one store operation or with compensating cleanup, and normalize `created_at`/`schema_version` in trusted code.
- **Acceptance check:** Recording a fact with an intent id from another tenant/engagement is rejected with a stable code; a simulated link-write failure leaves no orphan fact (or a retry-safe state).

### A-11 — Low — AnchorStore accepts unvalidated evidence references
- **Location:** `aegis/graph.py:64-95`.
- **Evidence:** `AnchorStore.add` checks `evidence_refs` is a list of strings and caps it at 50, but never verifies the referenced evidence exists in the same tenant/engagement (unlike `FactStore.record`). `tests/test_graph_v2.py:test_anchor_store_validation_scope_and_redaction` passes arbitrary `ev_1`.
- **Why it matters:** Anchors attached to nonexistent or cross-scope evidence weaken the graph's provenance and can mislead trace searches.
- **Required fix:** When a store is available, validate each evidence ref exists in scope, or clearly label anchors as advisory and not evidence-lineage records.
- **Acceptance check:** Anchor creation with an out-of-scope/missing evidence id fails closed; valid anchors still build graph nodes.

### A-12 — Low — Misplaced `assertRaises` in goal transition test
- **Location:** `tests/test_planner.py:50-53`.
- **Evidence:** Inside `with self.assertRaises(PlannerError)`, the first call is `transition(goal, "CANCELLED")` from `ACTIVE`, which is legal; the second call `transition(goal, "ACTIVE")` from `CANCELLED` raises and satisfies the assertion. The test therefore does not assert what its surrounding comment/sequence implies and mutates the goal unexpectedly.
- **Why it matters:** The test still passes but its intent is ambiguous; a future transition-table change could make it pass/fail for the wrong reason.
- **Required fix:** Split into explicit assertion(s): one for the legal `ACTIVE -> CANCELLED`, one for the illegal `CANCELLED -> ACTIVE` with `ILLEGAL_GOAL_TRANSITION`.
- **Acceptance check:** Each transition assertion is explicit and fails if the intended transition becomes legal/illegal incorrectly.

### A-13 — Low — Schema/documentation drift in migration 0003 and ADR-0014
- **Location:** `migrations/0003_planner.sql:106-107` (`request_sha256`, `response_sha256`) vs `aegis/proxy.py` receipt fields `request_body_sha256`, `response_body_sha256`; `docs/adr/0014-planner-state-models.md` names a `frontier` collection while `aegis/frontier.py` stores intents in the existing `intents` collection; `models.py` COLLECTIONS includes `frontier`.
- **Evidence:** Field names differ between the SQL table and receipt document; no code maps one to the other yet because the proxy uses document stores. The ADR/collection listing mentions `frontier` but there is no frontier collection in use.
- **Why it matters:** Future PostgreSQL ingestion or schema validation will hit a name mismatch; docs and implementation disagree on persisted collection names.
- **Required fix:** Align column names/ADR text with the document fields actually written (or add an explicit mapping), and remove or define the unused `frontier` collection.
- **Acceptance check:** Documented collection/table names match code and migration; a schema check or test confirms receipt field mapping when PG persistence is added.

## 3. What was NOT verified

- **Docker / Compose / Kubernetes / container builds:** No Docker/podman here. `deploy/docker/browser/Dockerfile`, `deploy/docker/proxy/Dockerfile`, `deploy/docker/proxy/proxy_entry.py` were reviewed by reading only; no image was built or run. The browser driver and proxy entrypoint were not executed.
- **PostgreSQL 16 + pgvector:** No server and no `psycopg` here. `migrations/0003_planner.sql`, `PgVectorMemoryStore` behavior, and the PostgreSQL tests in `tests/test_memory.py`/`tests/test_pgstore.py` did not run (skipped). A-3 is proven by code inspection, not a live DB run.
- **Live LLM providers (OpenAI/Ollama) / embeddings:** New embedding providers were tested only against injected fake HTTP openers. No live OpenAI or Ollama call was made.
- **Live Neo4j / GitHub / browser:** Not available; graph Cypher export and browser driver were not run live.
- **External tool binaries (Nuclei, sqlmap, Semgrep, nmap):** Not installed here. `aegis/tool_manifests.py` was tested with a mocked `_which`/runner only; argv, risk tiers and fail-closed missing-binary paths were tested, real tool execution was not.
- **Proof harness real sandbox execution:** `aegis/proof_harnesses.py` was tested with mocked `run_sandboxed` and by running `_HARNESS_SCRIPT` directly via `subprocess` against a loopback server. The full `run_sandboxed` unshare path with the harness was not executed here.
- **GitHub Actions / CI:** CI-only checks were not run in this environment.
- **Full suite summary:** `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .` -> `Ran 969 tests`, `OK (skipped=32)`, exit 0. Skipped tests include PostgreSQL/psycopg and optional native-crypto checks.

## 4. Verdict

`CHANGES REQUIRED`

Blocking items: **A-1** (High, reproduced cross-process duplicate claims), **A-2**
(High, proof harness cannot upgrade findings through the trusted proof path), plus
Medium items **A-3..A-9** (PG memory parity, worker trace search, OOB honesty,
browser image, proxy persistence/audit, default manifest change). Low notes
**A-10..A-13** are optional but should be fixed or explicitly recorded.
