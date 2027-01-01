# AEGIS v2 Wave 3 — binding contract (V2-07..V2-10)

Date: 2026-12-30. Binding for Wave 3. Extends `docs/ARCHITECTURE_V1.md` and ADR-0014.
Stdlib Python core only; optional adapters fail closed. No trust weakening.

## Shared model/state contract (orchestrator-owned)

- `aegis/models.py` additions are in ADR-0014: `Goal`, `Fact`, `EvidenceLink`,
  `AssetAnchor`, `EmbeddingIndex`, additive `Intent` fields, `GOAL_STATUSES`,
  `INTENT_STATUSES`, `FACT_KINDS`, new event types and collections.
- `migrations/0003_planner.sql` adds PostgreSQL tables and the `memories` version
  columns. SQLite `Store` uses document collections (including `intent_executions`)
  with the same names; frontier intent state uses the existing `intents` collection.
- Trust rules: planner/facts/memory never mint scope, approvals, findings, proof or
  trust flags. Actions run only through `ActionBroker.execute`. Stale lease owners
  (`fence_token` mismatch) cannot commit goal/intent/fact state. Facts require a
  non-empty `action_id`, `intent_id`, and evidence refs that exist in the same
  tenant and engagement. Mixed embedding versions fail closed. No LLM output can
  complete a goal, widen scope, or bypass approvals/egress.

## V2-07 — durable goals, intents, facts, frontier, graph

Owned by Planner Runtime (`aegis/planner.py`, `aegis/frontier.py`,
`tests/test_planner.py`, `tests/test_frontier.py`).

- `aegis/planner.py`:
  - `PlannerError(Exception)` with `.code`.
  - `GoalStore(store, *, now_fn=None)`: create/get/list/update goals with legal
    transitions (`PENDING -> ACTIVE|CANCELLED`, `ACTIVE -> BLOCKED|COMPLETED|FAILED|CANCELLED`,
    `BLOCKED -> ACTIVE|FAILED|CANCELLED`, terminal states closed). Completion requires
    non-empty evidence refs linked to facts in the same tenant/engagement; otherwise
    `GOAL_EVIDENCE_REQUIRED`. Tenant/engagement filters on all reads.
  - `FactStore(store, evidence_store=None, *, now_fn=None)`: `record(fact)` validates
    kind in `FACT_KINDS`, non-empty tenant/engagement/intent/action, statement capped
    and redacted, evidence refs non-empty, each ref exists in the same tenant and
    engagement (when a store/evidence_store is provided) and writes `EvidenceLink`
    docs. Emits `fact.recorded`. `trace(goal_id)` returns goal -> intents -> facts
    -> evidence links, tenant-scoped. Facts are immutable (no update path).
  - `PlannerState` helper if useful; no LLM calls.
- `aegis/frontier.py`:
  - **V3 update (2026-12-31):** see `docs/ARCHITECTURE_V3_ADDENDUM.md` for the
    binding changes to this contract. `Frontier` now requires the store to
    advertise `capabilities()` with `STORE_CAP_ATOMIC_CHANGE` (transactional
    `atomic_change`) or raises `FrontierError("STORE_ATOMIC_CHANGE_REQUIRED")`;
    the explicit single-process opt-in is `allow_process_local=True` and must
    not be used for multi-worker deployments. Planner/frontier event failures
    now write append-only `audit_gaps` markers, mark affected state
    `audit_degraded` and surface degraded status in the run manifest/exit code.
  - `Frontier(store, *, now_fn=None, lease_seconds=60, max_attempts=3, allow_process_local=False)`:
    `add_intent(goal_id=..., tenant_id=..., engagement_id=..., kind=..., tool=...,
    description=..., parameters=..., depends_on=[...]) -> dict` (Intent doc,
    validates depends_on exists in same scope, emits `intent.created`).
    `claim(worker_id, *, tenant_id, engagement_id) -> dict | None`: atomically (under
    a store lock; SQLite Store is thread-safe) pick the highest-priority PENDING
    intent whose dependencies are COMPLETED, or a CLAIMED/RUNNING intent with an
    expired lease and attempts < max_attempts; bump `fence_token`, set
    `lease_owner`, `lease_expires_at`, status `CLAIMED`, attempts+1; emit
    `intent.claimed`. `heartbeat(intent_id, worker_id, fence_token)` extends lease
    or raises `FrontierError("STALE_FENCE")`. `complete(intent_id, worker_id,
    fence_token, result=...)` / `fail(...)` require the current fence token and
    owner; stale calls raise `FrontierError("STALE_FENCE")` and write nothing.
    `release(intent_id, worker_id, fence_token)` returns to PENDING and clears lease.
    `summary(tenant_id, engagement_id)` returns counts per status + blocked intents.
  - Restart-safe: state is in the store; no in-memory lease authority.
- `aegis/graph.py` additions (owned by Reasoning & Memory for V2-09): anchors and
  worker trace search, `GraphRepository.build` includes anchors when present.

## V2-08 — event-driven planner and concurrent workers behind ActionBroker

Owned by Planner Runtime (`aegis/runner.py`, `aegis/agents.py`,
`aegis/specialists.py`, `aegis/supervisor.py`, `aegis/worker.py`,
`tests/test_autonomous_engine.py`, plus additive tests in existing owned test files).

- Add an optional autonomous mode to `run_scan` (keyword `engine="deterministic"|"autonomous"`,
  default `"deterministic"`; default path behavior and outputs must not change).
  In autonomous mode: planner creates a deterministic goal + intents from the
  inputs (source recon/scan, passive HTTP, verify) with no LLM required; workers
  claim intents from `Frontier`, execute through existing agents/ActionBroker with
  fresh contexts, record facts with lineage, and completion requires facts/evidence.
  Budget exhaustion or a blocked frontier must not return a clean result (exit
  incomplete/policy as appropriate). Existing leases/fencing from Wave 2 still apply.
- `AutonomousEngine` (in `aegis/planner.py` or `aegis/runner.py`) usable directly
  with injectable agents/handlers for deterministic tests: two different target
  observations produce different persisted intent graphs with no code change;
  concurrent workers can claim independent intents; facts wake planner; kill/restart
  resumes without duplicate side effects or lost lineage.
- Mentor/Reflector hook on Supervisor stall/loop events: deterministic no-LLM
  default, optional gateway call through `ModelGateway` only; output is advisory
  and cannot mint facts/actions/scope/approvals.
- Wire `PatchSpecialist` into `RemediationWorker` only under all `PatchConstraints`
  (deterministic fixers still authoritative; LLM proposal rejected if any constraint
  fails). No merge/deploy.
- Keep deterministic mode as the zero-LLM CI baseline.

## V2-09 — semantic memory, summarization, active graphs

Owned by Reasoning & Memory (`aegis/memory.py`, `aegis/gateway.py`,
`aegis/providers.py`, `aegis/graph.py`, `tests/test_memory_v2.py`,
`tests/test_graph_v2.py`, additive tests in existing owned test files).

- Configurable embedding providers (OpenAI/Ollama via existing provider HTTP
  pattern with injectable opener; hashed 64-dim fallback for offline tests).
  Every memory record stores `embedding_version`, `embedding_model`, `dimensions`.
  `EMBEDDING_DIM = 64` and existing `embed_text` behavior stay valid. Mixed-vector
  search across embedding versions is rejected (`EMBEDDING_VERSION_MISMATCH`) or
  filtered fail-closed; test it. Embedding model change requires explicit
  reindex/version isolation (`reindex` / new version); no silent mix.
- `ChainAST`-style summarization in `aegis/gateway.py` (bounded, redacted,
  event/action citations; never authoritative).
- Memory is cited planner context with provenance, invalidation (`invalidate`),
  opt-in cross-engagement recall, tenant filtering, prompt-injection defenses;
  memory never mints findings, approvals or scope.
- Graph: anchors (`AssetAnchor`), worker trace search (by worker/action/intent/
  fact), graph output remains deterministic/redacted/tenant-scoped.

## V2-10 — recording proxy, browser runtime, sessions, real tools

Owned by Active Tooling (`aegis/egress.py`, `aegis/sessions.py`, `aegis/tools.py`,
`aegis/tools_active.py`, `aegis/policy.py`, `deploy/docker/**`, new manifests under
`deploy/docker/tools/` or `tools/manifests/`, `tests/test_proxy.py`,
`tests/test_browser.py`, additive tests in owned test files).

- Recording egress proxy: library sidecar/server enforcing `EgressGuard` per request;
  loopback-only bind by default (`check_proxy_bind`); forwards only allowed
  requests pinned to resolved IP; writes redacted request/response receipts to
  `EvidenceStore` and `proxy_receipts` collection; blocks and records denied
  requests (fail closed); no credentials in receipts; bounded body size. Tests use
  loopback HTTP servers only.
- Draft browser driver container manifest (Dockerfile) implementing the
  `BROWSER_DRIVER` protocol with optional live view disabled by default; it is not
  a claim of hardened runtime posture (the container runtime must supply
  seccomp/user-namespace isolation) and was not built or run here. Sessions browser
  path still fails closed (`BROWSER_UNAVAILABLE`) when no driver exists; no silent
  external-driver prerequisite for default scan.
- Persistent terminal/Python sessions (cursor/chunks survive reload via store;
  isolated sandbox; still redacted/capped; no host execution).
- Tool manifests for Nuclei, sqlmap, Semgrep, nmap with strict argv schemas,
  version pins, risk tiers and fail-closed when binary absent; no shell=True; no
  new Python runtime dependencies. OpenAPI/Swagger/Postman intake as R1 data-only
  parser (bounded sizes, no network).
- Proof harness generalization (superseded by V3-01 on 2026-12-31; see
  `docs/ARCHITECTURE_V3_ADDENDUM.md`): Wave 3 added reversible loopback
  investigation harnesses (in-band reflected canary, auth-diff/IDOR, canary
  SQL/XSS probes) gated by strong R3 approvals. Under current contract
  `aegis-proof-v2` these four are `impact_capable=False`
  (`xss_canary`/`reflected_canary`/`sql_canary` cap at `REPRODUCED`; `auth_diff`
  caps at `CORROBORATED`) and `record_proof()` rejects their impact claims;
  only pinned `proof.lab_demo` currently reaches `IMPACT_DEMONSTRATED`.
  `aegis-proof-v1` payloads fail closed and unsupported classes fail closed with
  `PROOF_UNAVAILABLE`. Browser-execution and two-identity IDOR impact oracles
  remain deferred to V3-04/V3-06. The canary probe does not claim out-of-band
  callbacks.
- Scope/egress enforced at connection time including redirects and proxy traffic.

## Verification and honesty

- Full suite: `python3 -m unittest discover -s tests -t .` must pass.
- Docker/Compose/browser container builds, live Neo4j/OpenAI/Ollama, live GitHub,
  PostgreSQL/pgvector execution and real browser runs are not available in this VM:
  label them unverified. Loopback fakes are not live tests.
- Wave 3 delivered a recording forward proxy (refuses `CONNECT`) and a draft browser
  driver container manifest; MITM/TLS interception, persistent PTY/tmux containers
  and operator browser take-over are explicit caps. The V2-09 memory-on/off
  benchmark was not run; memory stays optional.
- Default deterministic `run_scan` keeps the v1 manifest shape: `engine` appears in
  manifest parameters only when it is non-default (`autonomous`).
- Do not claim "production ready", "autonomous red team", or "better than all four".
