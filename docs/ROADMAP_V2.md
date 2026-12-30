# Cerebrus — AEGIS v2 Roadmap (merged from the two review ZIPs)

Date: 2026-12-29. Status: binding plan for the v2 program.
Inputs (external attachments dated 2026-12-29, not part of this repo):
- Review A (`cerebrus-technical-review-and-comparison (1).zip`): "6-pillar upgrade" with
  P0/P1/P2 pillars.
- Review B (`cerebrus-technical-review-and-comparison.zip`, pinned to commit `2185fefe`):
  12 findings (`F-01`..`F-12`) and 12 roadmap items (`R-01`..`R-12`) in four gates.

This file merges both reviews, removes duplicates, sets one order, and maps every item
to current files and acceptance checks. The review loop that checks the work is in
`docs/EXPERTS_V2.md` and `docs/review-process.md`.

## 1. Verdict both reviews agree on

Cerebrus v1.0 is a strong governance and evidence chassis. The default scanner is
small: fixed four-role sequence (`aegis/runner.py:AGENT_ROLES`), nine regex rules
(`aegis/tools.py:RULES`), passive HTTP, one active reflection probe, and proof on one
pinned lab app (`aegis/tools_active.py:LAB_APP_SHA256`). Both reviews say the same:
keep the broker, signed RoE, evidence, and control plane; replace the engine and add
real dynamic tools.

## 2. Ordering decision

Review A starts with the engine and tools (its P0s). Review B starts with truth and
foundation correctness (Gates 0 and 1) and moves the engine to Gate 2.

**Review B's order wins.** Reasons:
1. A stronger engine will run LLM-proposed actions and hostile tools. Job fencing,
   stronger isolation, and truncation visibility must be correct before that.
2. Public claims and the benchmark contract must exist before tuning or benchmarking,
   or the results cannot be trusted.
3. Review B adds gaps that A misses: leaked job leases and duplicate side effects
   (`F-06`), hidden scan truncation (`F-09`), unreleased artifacts (`F-08`), and
   unpinned upstream baselines (`F-12`).

Review A's concrete details (file lists, tool names, effort, "keep the kernel") are
merged into the items below. No capability in either review is dropped. Where they
overlap, the merged item cites both.

## 3. Definition of done and honest boundary

"Production ready and better than all four references" means, for the authorized
assessment scope in `docs/PRODUCT_CHARTER.md`:
- measured discovery and proof quality on a frozen public suite with signed evidence;
- stronger governance, evidence, and safety guarantees than the four references;
- live-verified deployment, releases, and operator workflows.

It does **not** mean C2, persistence, lateral movement, credential dumping, evasion, or
destructive testing. The charter rejects those. "Better" must be proven on the chosen
scope with published results, not claimed by feature names. `AGENTS.md` rule 11 stays
binding: no "enterprise-grade", "autonomous exploitation", or "tamper-proof" wording.

## 4. Phases

### Phase 0 — Truth and evaluation contract

#### V2-01 — Align the product claim, pin upstream baselines, publish a capability matrix
- Sources: B `F-12`, `R-01`; A `QUESTION_VERDICTS` and `UPSTREAM_MATRIX`.
- Work: Reframe the top-level description to "evidence-first authorized assessment
  platform inspired by four projects". Pin exact upstream commit SHAs in
  `docs/pinned-sources.lock`. Every matrix row links to an upstream commit and a
  Cerebrus test or a documented absence. Separate deterministic scanner, optional
  adapters, and roadmap near the top of `README.md`. Regenerate the matrix per release.
- Files: `README.md`, `docs/PRODUCT_CHARTER.md`, `docs/UPSTREAM_MAPPING.md`,
  `docs/PROVENANCE.md`, `docs/pinned-sources.lock`, `docs/ROADMAP_V2.md`.
- Acceptance checks:
  - A new reader cannot mistake an optional adapter or a roadmap item for a default
    capability.
  - Every comparison row has a pinned upstream SHA and a file/test reference.
  - The words "autonomous red team" and "best of all four" do not appear as claims
    about current behavior.
  - `python3 -m unittest discover -s tests -t .` still passes (docs tests, if any).

#### V2-02 — Define and implement the public evaluation contract
- Sources: B `F-02`, `R-02`, acceptance gates; A pillar 6 (XBOW benchmark).
- Work: Write `docs/EVALUATION.md` and a runner under `benchmarks/`. Define target
  fixtures, blind and hinted tracks, proof requirements, seeds, cost metrics,
  false-positive review, and a result JSON schema. Add a deterministic local lab smoke
  suite now; design the XBOW 104-challenge track as an external, optional run.
- Files: `docs/EVALUATION.md`, `benchmarks/**` (new), `tests/test_benchmark_schema.py`
  (new), `.github/workflows/ci.yml` (smoke step only).
- Acceptance checks:
  - An independent runner reproduces the documented result schema from a clean
    checkout.
  - Blind and hinted tracks are separate fields and never merged into one score.
  - CI runs a deterministic smoke subset; full results are immutable and linked.
  - Unsupported and incomplete outcomes are reported separately from clean negatives.

### Phase 1 — Make the foundation production-correct

#### V2-03 — Fence job attempts and make external side effects idempotent
- Sources: B `F-06`, `R-03`; A pillar 5 (fence token), audit `controlplane-worker`.
- Work: Add monotonic `fence_token` to jobs and check it on every worker write. Add
  idempotency keys and durable side-effect records for `aegis/forge.py` draft PR
  creation and outbox consumers. Define recovery semantics per job kind.
- Files: `migrations/0001_init.sql` or new `migrations/0002_job_fence.sql`,
  `aegis/pgstore.py`, `aegis/worker.py`, `aegis/outbox.py`, `aegis/forge.py`,
  `controlplane/**`, `tests/test_job_fence.py` (new), `tests/test_forge.py`.
- Acceptance checks:
  - A stale worker cannot update job, finding, approval, remediation, or run state
    after lease loss.
  - A retried GitHub draft PR publish returns the same PR (test against the loopback
    fake; live check stays labeled unverified).
  - Outbox duplicate delivery is idempotent.
  - Chaos tests: database restart, worker kill, clock skew, expired approval during
    execution.

#### V2-04 — Harden crypto, sandbox, evidence encryption, and port-level scope
- Sources: B `F-07`, `F-10` (port scope part), `R-04`; A pillar 5.
- Work: Add an optional native `cryptography` backend for Ed25519 and
  ChaCha20-Poly1305 with versioned algorithm labels; keep pure-Python fallback for
  offline tests and verify legacy bundles. Add a seccomp-bpf profile and an optional
  rootless container/gVisor runner; move R0/R1 parsers out-of-process where feasible.
  Enforce port/protocol/method scope in `aegis/scope.py`, `aegis/policy.py`,
  `aegis/egress.py`. Define encryption defaults, key rotation, and retention by data
  class. No remote job or model parameter may enable an insecure fallback.
- Files: `aegis/crypto.py`, `aegis/evidence.py`, `aegis/sandbox.py`, `aegis/scope.py`,
  `aegis/policy.py`, `aegis/egress.py`, `docs/THREAT_MODEL.md`, tests
  (`tests/test_crypto_native.py`, `tests/test_scope_ports.py`, `tests/test_sandbox.py`).
- Acceptance checks:
  - Native and pure-Python implementations pass the same RFC vectors; old signed
    bundles verify.
  - No insecure fallback can be enabled by job payload or model output.
  - Independent adversarial review covers escape, syscall, filesystem, network, and
    resource-exhaustion paths.
  - Scope tests cover IPv4/IPv6, CIDR, ports, redirects, DNS change, and proxy bind.

#### V2-05 — Make scan truncation and caps visible in coverage and exit status
- Sources: B `F-09`, `R-05`; A gap list (narrow coverage).
- Work: Model discovered, selected, scanned, skipped, truncated, and unsupported files
  separately. Current caps: `MAX_SOURCE_LIST_ENTRIES = 200` and `RULES` in
  `aegis/tools.py`; `AgentContext.max_files = 50` in `aegis/agents.py`; digest cap
  500 files / 20 MB in `aegis/runner.py` and `aegis/remediation.py`; sandbox copy cap
  2000 files / 32 MB in `aegis/sandbox.py`. Propagate "incomplete" into run records,
  manifests, reports, SARIF, viewer, and exit codes.
- Files: `aegis/tools.py`, `aegis/agents.py`, `aegis/runner.py`, `aegis/coverage.py`,
  `aegis/report.py`, `aegis/cli.py`, `aegis/remediation.py`, new test file.
- Acceptance checks:
  - A repository larger than any cap cannot return a clean result unless the operator
    explicitly narrows and signs the scanned scope.
  - Reports list truncation reasons and exact unscanned counts per asset and engine.
  - Exit codes distinguish clean, findings, and incomplete coverage.
  - Existing tests pass; new tests cover each cap and the clean-result guard.

#### V2-06 — Verify full-stack, browser, and release engineering
- Sources: B `F-08`, `F-11` (part), `R-06`; A pillar 6 (live CI, console E2E); A gap
  "live verification".
- Work: Build images and run Compose smoke from an empty workspace in CI; add a kind
  job for Kubernetes. Run scheduled live-adapter tests (LLM, GitHub, Neo4j) in
  sanitized environments. Add Playwright E2E for login, queue, pause/resume/cancel,
  approvals, remediation, retest, reload/replay, SSE reconnect, RBAC denial, and
  desktop/mobile sizes. Publish versioned signed artifacts with SBOM and provenance.
- Files: `deploy/**`, `console/**`, `.github/workflows/**`, `scripts/**`,
  `tests/e2e/**` (new), `docs/RELEASE.md` (new).
- Acceptance checks:
  - CI builds every image and runs Compose smoke and kind deployment.
  - Playwright covers allowed and denied workflows for every role.
  - A clean install of a tagged release reproduces the lab result without repo-local
    tooling.
  - Upgrade, rollback, backup, and restore drills pass and are recorded.
- Note: Items marked unverified in this environment stay labeled unverified until CI
  or a real host runs them.

### Phase 2 — Build the autonomous engine

#### V2-07 — Durable goals, intents, facts, and frontier state
- Sources: B `F-01`, `F-04`, `R-07`, `R-08`; A pillar 1, pillar 4; A gap "passive graph".
- Work: Add transactional models for goal, intent, fact, provenance, dependencies,
  leases, and evidence links. Keep the document store where it fits. Add asset and
  exploration graphs with anchors and worker trace search.
- Files: `migrations/**`, new `aegis/planner.py`, new `aegis/frontier.py`,
  `aegis/graph.py`, `aegis/models.py` (deliberate contract change + ADR), tests.
- Acceptance checks:
  - State transitions are restart-safe, tenant-safe, and traceable from goal to
    evidence.
  - Every new fact links to its action and evidence.
  - Changing an embedding model forces explicit reindex/version isolation.

#### V2-08 — Event-driven planner and concurrent workers behind ActionBroker
- Sources: B `F-01`, `R-08`; A pillar 1, P0 "LLM Planner and Worker loop"; B `F-04`.
- Work: Replace the fixed four-role loop (`aegis/runner.py`) with an optional
  autonomous mode. A planner reads graph state and dispatches bounded intents.
  Workers claim intents concurrently, run fresh contexts, write facts that wake the
  planner, and propose actions only through `ActionBroker`. Add a Mentor/Reflector
  hook on Supervisor stall/loop events. Wire `PatchSpecialist` into
  `RemediationWorker` under all `PatchConstraints`. Keep deterministic mode as the
  zero-LLM CI baseline.
- Files: `aegis/runner.py`, `aegis/agents.py`, `aegis/specialists.py`,
  `aegis/supervisor.py`, `aegis/remediation.py`, `aegis/worker.py`, tests.
- Acceptance checks:
  - Two different target observations produce different persisted intent graphs with
    no code change.
  - Workers execute independent intents concurrently; facts wake the planner.
  - Kill/restart at every state resumes with no duplicate side effects or lost lineage.
  - Goal completion requires evidence; budget exhaustion or a blocked frontier cannot
    return a clean result.
  - Every LLM action stays bound to signed RoE, pinned egress, and approvals.

#### V2-09 — Real semantic memory, ChainAST summarization, and active graphs
- Sources: B `F-04`, `R-09`; A pillar 4; A gap memory/graph.
- Work: Replace the 64-dim hashed bag-of-words embedding (`aegis/memory.py`) with
  configurable embedding providers (OpenAI/Ollama) and versioned dimensions; keep the
  hashed fallback for offline unit tests. Add `ChainAST`-style summarization in
  `aegis/gateway.py`. Make memory cited planner context with provenance, invalidation,
  opt-in cross-engagement recall, tenant filtering, and prompt-injection defenses.
- Files: `aegis/memory.py`, `aegis/gateway.py`, `aegis/providers.py`, `aegis/graph.py`,
  `aegis/planner.py`, `migrations/**`, tests.
- Acceptance checks:
  - Planner queries return cited facts and assets; memory never mints findings,
    approvals, or scope.
  - Mixed-vector search across embedding versions is rejected.
  - Cross-engagement recall is opt-in, tenant-filtered, and tested against leakage and
    injection.
  - A benchmark shows memory-on versus memory-off outcomes; if it shows no benefit,
    the feature stays optional. **Wave 3 cap:** this benchmark was not run in this
    wave; memory stays an optional adapter and no benefit is claimed.

#### V2-10 — Default recording proxy, browser runtime, persistent sessions, and real tools
- Sources: B `F-03`, `R-10`; A pillars 2 and 3; A gaps "tools/proxy" and "R3 lab".
- Work: Ship a recording MITM egress proxy sidecar that enforces `EgressGuard` per
  request and writes redacted request/response receipts to `EvidenceStore`. Ship a
  Playwright/Chromium driver container implementing `BROWSER_DRIVER` with
  optional live view and operator take-over. Upgrade `SessionManager` terminal and
  Python sessions to persistent PTY/tmux sessions in isolated containers. Wrap Nuclei,
  sqlmap, Semgrep, and nmap in versioned manifest tools with strict argv schemas. Add
  OpenAPI/Swagger/Postman intake and endpoint enumeration as R1/R2 tools. Generalize
  `proof.lab_demo` into capability-scoped reversible harnesses (OOB canary, auth-diff
  /IDOR oracle, canary SQL/XSS probes) gated by strong R3 approvals and two-actor
  `FindingService.record_proof()`.
  **Delivered in Wave 3 as:** a recording forward proxy (refuses `CONNECT`, not a
  MITM/TLS interception proxy), a draft unverified browser driver container manifest
  with live view disabled by default (origin-checked; container runtime must supply
  isolation), persisted session chunks/redacted URLs (no PTY/tmux containers or
  operator take-over), pinned manifest tools with runtime version checks, JSON
  OpenAPI/Swagger/Postman intake, and reversible harnesses (auth-diff/IDOR, canary
  SQL/XSS, and an in-band `reflected_canary` instead of OOB) wired to
  `record_proof()`. The undelivered parts are explicit Wave 3/4 caps, not claims.
- Files: `aegis/egress.py`, `aegis/sessions.py`, `aegis/tools.py`,
  `aegis/tools_active.py`, `aegis/proof.py`, `aegis/policy.py`, `deploy/docker/**`,
  tests, new tool manifests.
- Acceptance checks:
  - Every default-scan capability works from a clean documented install; no silent
    external-driver prerequisite.
  - Dynamic findings link sanitized request/response or browser evidence and a
    replayable verification action.
  - Scope and egress are enforced at connection time for every tool, including
    redirects and proxy traffic.
  - Authenticated access-control, injection, SSRF, and client-side labs are supported
    before any broad OWASP claim.

### Phase 3 — Proof, fix loop, and public parity

#### V2-11 — Behavioral proof plugins, general autofix, and idempotent draft PRs
- Sources: B `F-05`, `R-11`; A pillars 1 and 3 (PatchSpecialist, general proof); A
  gap "SAST/autofix".
- Work: Per-class proof plugins with setup, control, exploit, cleanup, and evidence
  contracts. Add AST/Semgrep-class static rules. Generate behavioral regression tests
  that fail on the original target and pass on a clean patched rebuild.
  `PatchSpecialist` proposals pass every constraint, sandbox test, and redaction
  check. External PR creation is idempotent under retry. Draft PRs only.
- Files: `aegis/proof.py`, `aegis/tools_active.py`, `aegis/tools.py`,
  `aegis/remediation.py`, `aegis/forge.py`, `aegis/retest.py`, `aegis/specialists.py`,
  tests.
- Acceptance checks:
  - Each proof declares preconditions, control result, impact result, cleanup, and
    artifact hashes; failed cleanup blocks success.
  - Regression tests fail before and pass after for the same behavioral reason on a
    clean rebuild.
  - Unsupported fixes report `UNSUPPORTED` and never create `FIX_READY`.
  - A retried PR publish returns the same draft PR; tested against a real test repo
    in CI, labeled unverified until then.

#### V2-12 — Publish frozen comparative results and close the loop
- Sources: B `F-02`, `F-12`, `R-12`; A pillar 6.
- Work: Run Cerebrus and feasible reference baselines on the same pinned tasks;
  publish per-task pass/fail, proof artifact, trace, time, tokens, and cost across at
  least three seeds. Convert failures into named planning or detection items. Publish
  per-level XBOW results for autonomous mode with signed evidence bundles.
- Files: `benchmarks/**`, `docs/EVALUATION.md`, `docs/UPSTREAM_MAPPING.md`,
  `README.md`, `.github/workflows/**`.
- Acceptance checks:
  - Claims of comparability cite versioned results by use case.
  - No aggregate score hides unsupported classes or incomplete runs.
  - Failure list feeds new roadmap items; no item is closed without a passing check.

### Phase 4 — Production operations beyond the references

#### V2-13 — Identity, multi-tenant isolation, and production data controls
- Sources: B `F-10`, `R-06` (part); A pillar 5 (SSE tickets, metrics); audit
  `controlplane-worker`.
- Work: Add port/protocol/method scope (if not done in V2-04), OIDC/SAML and MFA,
  short-lived single-use SSE stream tickets replacing `?token=`, authenticated
  `/metrics` or listener isolation, tenant-isolation tests for every REST/GraphQL/SSE
  query, TLS examples, and retention/key-rotation jobs.
- Files: `controlplane/**`, `aegis/evidence.py`, `aegis/crypto.py`, `deploy/**`,
  `migrations/**`, tests.
- Acceptance checks:
  - Cross-tenant tests cover every query, job payload, evidence key, and
    memory/graph lookup.
  - Default browser flows never put tokens in URL query strings.
  - Production docs include backup/restore, incident response, revocation, and key
    rotation drills.

#### V2-14 — Adversarial, compatibility, and supply-chain testing
- Sources: B `F-11`, `R-06` (part); A gap "live verification".
- Work: Add fuzz targets for URL/scope canonicalization, JSON-RPC/MCP, signatures,
  bundles, and GraphQL. Add Go race tests, coverage gates for critical packages,
  dependency and secret scans, image scans, and upgrade tests that verify old signed
  evidence and state against each new release.
- Files: `tests/**`, `fuzz/**` (new), `controlplane/**`, `.github/workflows/**`.
- Acceptance checks:
  - Fuzz corpora and crashes are versioned, reproduced in CI, and run for bounded
    time per change plus longer scheduled runs.
  - Race and coverage jobs gate critical packages with justified thresholds.
  - Dependency, secret, and image scans fail on defined severity with an exception
    registry.
  - Each release verifies evidence and state from the previous release.

#### V2-15 — Multi-worker scale and operational drills
- Sources: B `F-08`, `F-06`, `R-06`; A pillar 6.
- Work: Scale tests for concurrent workers, reclaim storms, DB restart, clock skew,
  expired approval mid-execution, backup/restore, and upgrade/rollback. Publish
  throughput and memory numbers for small, medium, and large repositories.
- Files: `scripts/**`, `tests/**`, `deploy/**`, `docs/RELEASE.md`, benchmarks.
- Acceptance checks:
  - Chaos matrix passes with no stale writes or duplicate remote objects.
  - Published performance numbers come from the recorded benchmark run.
  - Release checklist and rollback drill are executed and recorded for each tag.

## 5. Item map (one place)

| ID | Phase | Priority | From A | From B | Main files |
|---|---|---|---|---|---|
| V2-01 | 0 | P0 | General verdict, upstream matrix | F-12, R-01 | README, docs/*, pinned-sources.lock |
| V2-02 | 0 | P0 | Pillar 6 (benchmark) | F-02, R-02 | docs/EVALUATION.md, benchmarks/** |
| V2-03 | 1 | P0 | Pillar 5 (fencing) | F-06, R-03 | migrations, pgstore, worker, forge, outbox, controlplane |
| V2-04 | 1 | P1 | Pillar 5 | F-07, F-10, R-04 | crypto, evidence, sandbox, scope, policy, egress |
| V2-05 | 1 | P1 | Gap list (coverage) | F-09, R-05 | tools, agents, runner, coverage, report, cli |
| V2-06 | 1 | P1 | Pillar 6 (CI/E2E) | F-08, F-11, R-06 | deploy, console, CI, scripts, RELEASE.md |
| V2-07 | 2 | P0 | Pillars 1, 4 | F-01, F-04, R-07 | planner, frontier, graph, models, migrations |
| V2-08 | 2 | P0 | Pillars 1, 3 | F-01, R-08 | runner, agents, specialists, supervisor, remediation, worker |
| V2-09 | 2 | P1 | Pillar 4 | F-04, R-09 | memory, gateway, providers, graph, planner |
| V2-10 | 2 | P0 | Pillars 2, 3 | F-03, R-10 | egress, sessions, tools, tools_active, proof, policy, deploy |
| V2-11 | 3 | P1 | Pillars 1, 3 | F-05, R-11 | proof, tools_active, tools, remediation, forge, retest, specialists |
| V2-12 | 3 | P0 | Pillar 6 | F-02, F-12, R-12 | benchmarks, docs, README, CI |
| V2-13 | 4 | P2 | Pillar 5 | F-10 | controlplane, evidence, crypto, deploy, migrations |
| V2-14 | 4 | P2 | Gap list | F-11, R-06 | tests, fuzz, controlplane, CI |
| V2-15 | 4 | P2 | Pillar 6 | F-08, F-06, R-06 | scripts, tests, deploy, RELEASE.md |

## 6. Execution waves and stop rule

- Wave 1: V2-01, V2-02, V2-05. Small, testable, no contract change to `aegis/models.py`.
- Wave 2: V2-03, V2-04, V2-06. Needs PostgreSQL venv, container runtime, or CI.
- Wave 3: V2-07, V2-08, V2-09, V2-10. Needs an ADR for model changes and new runtime
  images.
- Wave 4: V2-11, V2-12, V2-13, V2-14, V2-15.

Each wave uses the same loop: implement with domain experts, then a fresh set of
reviewers checks the wave and writes
`docs/reviews/v2-wave-N-round-M-{security,assurance,product}.md`. Fix every blocker,
high, and medium item; record the fixes in `docs/reviews/v2-wave-N-round-M-fixes.md`;
re-review. A wave closes only when all reviewers state "NO FURTHER REQUIRED CHANGES"
or the orchestrator records a cap with residual risks. The roadmap item is done only
when its acceptance checks pass with evidence.

Wave status:
- Wave 1 (V2-01, V2-02, V2-05): **closed** at round 3. All three critics returned
  `NO FURTHER REQUIRED CHANGES`. Records: `docs/reviews/v2-wave-1-*`. Residual low
  notes are listed in `docs/reviews/v2-wave-1-loop-summary.md`.
- Wave 2 (V2-03, V2-04, V2-06): **closed** at round 4. All three critics returned
  `NO FURTHER REQUIRED CHANGES`. Records: `docs/reviews/v2-wave-2-*` and
  `v2-wave-2-loop-summary.md`. Local evidence: 886 Python tests OK (12 skipped), Go
  tests/vet/build. **V2-03 / V2-04:** implemented and locally tested; live PostgreSQL
  execution (`migrations/0002_job_fence.sql`, fencing SQL, `--store-dsn` rekey), native
  `cryptography` parity and rootless podman/gVisor/seccomp blocked-syscall behavior
  are CI-only or unverified here. **V2-06 cap:** release scripts, trusted-key
  verification, SBOM, clean-install reproduction and static workflow/E2E checks pass
  locally; Docker builds, Compose smoke, kind/Kubernetes, Playwright browser E2E,
  GitHub Actions runs and upgrade/rollback/backup/restore drills were **not run** in
  this VM. V2-06 is therefore **not fully done** until CI and a real host run those
  checks; see `docs/RELEASE.md` for the recorded cap and residual risks.
- Wave 3 (V2-07, V2-08, V2-09, V2-10): **closed at round 3** — all three critics
  returned `NO FURTHER REQUIRED CHANGES` (ADR-0014 accepted for additive
  `aegis/models.py` changes; contract `docs/ARCHITECTURE_V2.md`; migration
  `0003_planner.sql`). Records: `docs/reviews/v2-wave-3-*` and
  `v2-wave-3-loop-summary.md`. Delivered scope: durable goals/facts/frontier with
  atomic cross-process claims, leases, fence tokens and idempotent execution
  records (V2-07); optional autonomous engine with deterministic default and
  unchanged default manifest shape, advisory Mentor/Reflector hook, constraint-gated
  `PatchSpecialist` wiring (V2-08); versioned embeddings with fail-closed mixed
  versions, explicit reindex/invalidation, opt-in cross-engagement recall, advisory
  `ChainAST` summarization, anchors and worker trace search (V2-09); loopback-only
  recording forward proxy (refuses `CONNECT`, egress on requests/redirects, pinned
  IPs, redacted receipts), draft browser driver container manifest (unbuilt here),
  persisted session chunks/redacted URLs, pinned manifest tools with runtime version
  checks, JSON OpenAPI/Swagger/Postman intake, and reversible proof harnesses
  (auth-diff/IDOR, canary SQL/XSS; the canary probe is in-band `reflected_canary`,
  not OOB) wired to `record_proof()` (V2-10). **Wave 3 caps:** not a MITM/TLS
  interception proxy; no persistent PTY/tmux containers or operator browser
  take-over; Docker images, PostgreSQL/pgvector execution of migration 0003 and
  `PgVectorMemoryStore` parity, real external tool binaries, live OpenAI/Ollama
  embeddings, real Chromium runs and CI runs are unverified here; the V2-09
  memory-on/off benchmark was not run. See `docs/reviews/v2-wave-3-loop-summary.md`
  for the final loop record and residual risks.
- Wave 4 (V2-11, V2-12, V2-13, V2-14, V2-15): **closed at round 3; all three
  fresh critics returned `NO FURTHER REQUIRED CHANGES`; caps recorded; critic
  loop records in `docs/reviews/v2-wave-4-*` and `v2-wave-4-loop-summary.md`.**
  Contract: `docs/ARCHITECTURE_V4.md`. Delivered scope: per-class proof plugin
  contracts with preconditions/control/impact/cleanup/artifact hashes accepted via
  unchanged trusted `record_proof()` checks, AST-class static rules (`AEGIS-AST-*`),
  regression tests that must fail on the unpatched tree and pass after the patch,
  constraint/redaction checks on `PatchSpecialist` proposals and loopback-fake
  draft-PR retry idempotency (V2-11); schema-validated, immutable checksummed result
  publisher plus one frozen local smoke result under `releases/benchmarks/`
  (V2-12); SSE single-use tickets (no `?token=` in URLs), authenticated `/metrics`,
  stdlib TOTP MFA, cross-tenant REST/SSE/GraphQL/memory/graph tests, retention and
  key-rotation scripts, TLS examples and `docs/OPERATIONS.md` (V2-13); bounded fuzz
  runner/corpora plus Go seed tests, v1 bundle/state compatibility fixtures,
  race/coverage/dependency/secret/image CI gate definitions, exception registry and
  `docs/SUPPLY_CHAIN.md` (V2-14); local SQLite chaos matrix (7/7) and small/medium/
  large scale benchmark recorded in `docs/DRILLS.md` and `docs/BENCHMARKS.md` (V2-15).
  **Wave 4 caps:** reference-project baselines and XBOW were **not run** (no
  comparative/parity claim); live GitHub draft-PR idempotency, GitHub Actions/CI
  workflows, live PostgreSQL/pgvector migration 0004 and multi-worker scale,
  Docker/Compose/kind, real-host TLS/backup/rollback/key-rotation drills, live
  providers/browser/tool binaries were **not run** here; OIDC/SAML federation is not
  implemented; SSE tickets and MFA challenges are in-process (single-replica);
  retention has no built-in scheduler; live PostgreSQL scale and remote GitHub
  rollback drills remain unverified.

This roadmap is the plan, not evidence of parity. Even with Waves 1-4 implemented,
Cerebrus is not production ready and not comparable to the four reference projects
in autonomous capability: comparative/independent evaluation, live CI/host
verification and capped items remain open.
