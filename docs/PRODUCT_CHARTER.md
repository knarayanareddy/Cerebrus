# Cerebrus — AEGIS v1.0 Product Charter

Date: 2026-12-29. Status: v1.0 extension of the v0.1 core. Owner: project maintainers.
Derived from the AEGIS brief (`roadmap-app/src/data.ts`). The binding technical contract for
this release is `docs/ARCHITECTURE_V1.md` on top of `docs/ARCHITECTURE_MVP.md` and its addendum.

## 1. Product statement

Cerebrus is an open-source, self-hosted, **evidence-first authorized assessment
platform** for testing applications, APIs and source repositories that you own or have
explicit written authorization to assess. It is inspired by patterns from Decepticon,
PentAGI, ARTEX and Strix: a signed Rules of Engagement (RoE), one deterministic admission
gate, hash-bound evidence, independent verification of findings, a constrained fix-and-retest
loop, and portable reports (SARIF, JSON, Markdown), with an optional Go/PostgreSQL/React
control plane.

The default v1.0 scanner is deterministic: a fixed four-role sequence, nine line-oriented
regex rules, passive HTTP observation, one bounded active reflection probe, and proof on
one SHA-256-pinned lab fixture. LLM specialists, the memory/graph adapters, the control
plane, and the console are optional layers, not the default scan loop. v1.0 does **not**
run autonomous LLM attack loops, ships **no browser driver**, has **no MITM traffic
recorder**, and has **no general dynamic proof** outside the pinned lab. It is not
production ready and does not claim parity with the four references. The ordered v2 plan
is `docs/ROADMAP_V2.md`; the pinned baselines and capability matrix are in
`docs/UPSTREAM_MAPPING.md`.

**Use this tool only on systems you own or have explicit written authorization to assess.**
It is not an "autonomous hacking agent". It does not attack arbitrary internet targets.

**v2 Wave 4 note (2026-12-30):** the v1.0 sections below are the historical baseline.
Waves 1-4 of `docs/ROADMAP_V2.md` are implemented with recorded caps (see
`docs/ARCHITECTURE_V2.md`, `docs/ARCHITECTURE_V4.md`, `docs/OPERATIONS.md`,
`docs/SUPPLY_CHAIN.md`, `docs/DRILLS.md`, `docs/BENCHMARKS.md`). No comparative
reference/XBOW result, live CI/host verification or production-readiness claim exists;
OIDC/SAML, multi-replica in-memory SSE/MFA state, live PostgreSQL multi-worker scale
and real-host drills remain open caps.

## 2. First user and authorized use

- First user: an internal security or platform engineer who tests company-owned web
  applications and source repositories in a local lab or disposable staging environment.
- First environment: local lab. `labs/vulnerable_app/app.py` is deliberately insecure and
  loopback-only.
- Authorized asset classes: a local source repository (`repo:<name>`), loopback HTTP services
  (`127.0.0.1`, `localhost`), and lab hostnames declared in the signed RoE.
- Testing windows, rate limits, risk tier, allowed tools and budgets are declared in the RoE.
  Every action is checked against them at run time.

## 3. Roles

| Role | Responsibility |
|---|---|
| System owner | Owns the target and lab. Approves the engagement. |
| Security lead / approver | Signs and approves the RoE and R2/R3 action approvals. Owns the threat model. |
| Operator (`user:*` / `operator:*`, control-plane role `operator`) | Runs scans, reviews findings, handles remediation/retest, may override severity with a written reason. |
| Viewer (`viewer`) | Read-only console/API access. |
| Admin (`admin`) | Manages users and API tokens in the control plane. |
| Worker | Holds the operator key; executes queue jobs and signs approvals on request. |
| Agent actors (`agent:*`) | Propose actions through the broker. They cannot approve, sign, widen scope, or override severity. |

## 4. Non-goals for v1

- No autonomous internet-wide discovery, no scanning of third-party systems.
- No post-exploitation, persistence, C2, lateral movement, credential dumping, evasion, or
  destructive testing; no real-data exfiltration.
- No self-approval, self-merge, or self-deployment by agents. Draft PRs only; humans review,
  merge and deploy.
- No production targets in v1. Production observation is a later trust tier (Phase 11).
- No LLM is required. Built-in agents are deterministic. LLM specialists are optional,
  untrusted helpers and cannot create authoritative state.
- Proof above `IMPACT_DEMONSTRATED` is never produced; that level exists only for the
  pinned lab fixture via the explicit R3 two-action proof.
- Default scope is host/CIDR/repo; optional signed-RoE entries restrict port and protocol
  and HTTP methods, and malformed entries fail closed.
- No claim of enterprise-grade isolation: the default namespace sandbox shares the host
  kernel and has no seccomp; an opt-in library-only seccomp-bpf profile and rootless
  podman/gVisor runner fail closed when unavailable, and no shipped CLI/worker/tool caller
  enables them yet. R0/R1 tools run in-process.

## 5. v1.0 scope (what is in)

- Signed RoE with Ed25519 (default for new keys) or HMAC-SHA256, revisions, approval,
  revocation; signed single-use approvals bound to tenant, engagement, action hash, RoE
  revision and strength.
- Deterministic admission gate (`ALLOW` / `REQUIRE_APPROVAL` / `DENY`) with stable reason
  codes and fail-closed behavior; egress guard with pinned IPs and redirect re-checks.
- Tools: R0 `source.list`, `source.read`, `code.scan`; R1 `http.observe`; R2
  `http.active_probe`, `terminal.session`, `python.session`, `browser.session` (honest
  `BROWSER_UNAVAILABLE` without a driver); R3 `proof.lab_demo`.
- Linux namespace sandbox for R2/R3 tools and remediation tests (user, mount, PID, network,
  IPC, UTS; chroot; read-only work copy; rlimits; timeout; cleanup; fail closed).
- Content-addressed evidence with redaction, hash verification, offline-verifiable signed
  bundles (HMAC or Ed25519), and **opt-in** ChaCha20-Poly1305 encryption at rest.
- Finding lifecycle: DRAFT → TRIAGE → VALIDATED (independent verifier, fresh evidence,
  different action) → FIX_READY → RETEST_REQUIRED → FIXED, plus FALSE_POSITIVE,
  ACCEPTED_RISK, CANNOT_CONFIRM branches. Proof levels up to REPRODUCED in a default scan;
  `IMPACT_DEMONSTRATED` only via `record_proof` with two independent R3 proof actions.
- Phase 08 remediation: narrow deterministic fixers (secret, debug, TLS, XSS patterns),
  fresh worktree, unified diff, generated regression test, project tests when present,
  constraint checks (files/lines/dependencies/secrets/rule hits), redacted evidence,
  local draft branch/PR body or GitHub **draft** PR (draft: true verified; never merge),
  and clean retest with an explicit environment/source comparison record.
- Optional LLM gateway with real provider adapters (OpenAI-compatible, Anthropic, Ollama),
  tiered routing/failover/circuit breakers/budgets/cost accounting, RoE
  `external_model_content` policy enforcement, and untrusted specialists (plan/triage/patch
  helpers).
- Advisory semantic memory (SQLite fallback, optional pgvector) with tenant isolation and
  redaction; graph export and optional Neo4j sync.
- Go control plane: REST/SSE, read-only GraphQL, multi-user auth (scrypt, sessions, API
  tokens, RBAC), job queue with leases/reclaim/retry, transactional outbox, engagement graph
  view, Prometheus `/metrics`; Python queue worker; PostgreSQL 16 + pgvector schema.
- React/TypeScript console: login, dashboard, runs + new-run form, findings with legal
  lifecycle actions and job status, approvals/actions, agent tree/exploration graph,
  coverage, remediations, admin users/tokens.
- MCP server (broker-gated, allowlisted tools) and client adapter (untrusted servers as
  R2/R3), Ed25519-signed data-only skill packs, SARIF baseline suppression (dedup-key only),
  watch mode, CLI pause/cancel/resume, OTLP telemetry export (Python side), Docker/Compose/
  Kubernetes/observability manifests (structurally validated only).

## 6. Exit gates (brief G0–G11) — status in v1.0

| Gate | Brief meaning | v1.0 status |
|---|---|---|
| G0 | Charter, threat model, licence route, pinned sources | Partial: documents updated for v1.0 and third-party notices added; upstream snapshots are pinned by commit SHA in `docs/pinned-sources.lock` (observed 2026-12-29; no upstream code imported); the product wording is now "evidence-first authorized assessment platform"; legal review and packaged releases are still required before a public release. |
| G1 | Architecture spine and canonical contracts | Partial/met: Python core contracts, OpenAPI 3.1, JSON Schemas, ADRs 0001–0013; still no protobuf. |
| G2 | Signed RoE and deterministic admission control | Met in-process for the shipped CLI/API path: Ed25519/HMAC, deterministic gate, signed approvals, tenant binding, atomic consumption on PostgreSQL. No external IdP/MFA. |
| G3 | Ephemeral sandbox and tool broker | Partial: OS namespace sandbox for R2/R3 tools and remediation tests, fail-closed; library-only opt-in seccomp profile and rootless podman/gVisor runner (not enabled by shipped callers, not run here); no AppArmor, no separate network sidecar, no container-per-run orchestrator; R0/R1 in-process. |
| G4 | Durable graphs, evidence and memory | Partial: PostgreSQL store/outbox/queue, evidence store with optional encryption, optional pgvector memory, graph export + Neo4j adapter (fake-tested). Memory and Neo4j are not on the default scan path. |
| G5 | Single-agent vertical slice | Met: CLI, loopback viewer, REST/SSE control plane, React console, reports, pause/resume/cancel (CLI and API). |
| G6 | OPPLAN, specialists and supervision | Partial: objective list, deterministic specialists, supervisor, optional `plan --llm`; no automatic multi-agent scheduler. |
| G7 | Independent validation and proof strength | Partial/met for lab: independent Verifier, proof levels up to REPRODUCED, explicit R3 two-action lab proof for IMPACT_DEMONSTRATED; no real-data impact demo. |
| G8 | Remediation, PRs and retest | Implemented for the supported deterministic rules: constrained patch, regression test, draft PR, clean retest with explicit comparison and fresh evidence. Not general-purpose autofix; unsupported rules are rejected honestly. |
| G9 | Developer platform, CI and integrations | Partial: SARIF + baseline, JSON, exit codes, headless CLI, MCP adapters, signed skill packs, watch mode; no issue-tracker/chat webhooks. |
| G10 | Evaluation, adversarial hardening, observability | v1.0 baseline partial; **v2 Wave 4 update:** 1000+ tests, fuzz corpora/runner, frozen local smoke result publisher, v1 compatibility fixtures, race/coverage/secret/dependency/image CI gate definitions, local SQLite chaos/scale drills (`docs/DRILLS.md`, `docs/BENCHMARKS.md`); reference baselines/XBOW and CI runs remain unverified. |
| G11 | Staged rollout and continuous assurance | v1.0 baseline not started; **v2 Wave 4 update:** operator runbooks for backup/restore, incident response/revocation, key rotation and TLS examples (`docs/OPERATIONS.md`, `deploy/tls/`) plus local SQLite recovery drills recorded; live PostgreSQL/Docker/Kubernetes/host drills and per-tag release drills remain unverified. |

## 7. Known limitations of v1.0

- Pure-Python Ed25519/ChaCha20-Poly1305 are RFC-vector tested but not constant-time.
- The default namespace sandbox shares the host kernel and lacks seccomp; an opt-in
  library-only seccomp profile and rootless podman/gVisor runner exist but no shipped
  caller enables them. R0/R1 tools run in-process.
- Evidence encryption is opt-in; metadata, reports and stores are plaintext with owner-only
  permissions. Key rotation is available via `EvidenceStore.rekey`/CLI `evidence rekey`;
  automatic retention/deletion jobs are not implemented.
- Neo4j sync, GitHub draft PRs, LLM providers and OTLP export are tested against loopback
  fakes; no live service was used here. Browser sessions need a bring-your-own driver.
- Docker and Kubernetes assets were not built or applied in this environment.
- The control plane is single-tenant (`default`) per deployment; tenant columns/filters exist
  and are tested, but multi-customer hosting needs a separate review.
- Static rules give rule-default severities. Remediation supports four narrow rule classes;
  other findings are rejected as `UNSUPPORTED_RULE`.
- Baseline suppression matches only trusted dedup keys of already triaged
  (`FALSE_POSITIVE`/`ACCEPTED_RISK`) findings; signed baselines are verified on `run`.
- Scope is host/CIDR/repo by default; optional signed-RoE entries add port, protocol and
  HTTP-method limits. Native `cryptography` parity and live PostgreSQL fencing tests run
  in CI, not in the development VM; Docker/Kubernetes/Playwright release checks are
  unverified until CI or a real host runs them.
- Raw evidence can contain secrets; use redacted copies for review.

## 8. Decision process

See `docs/review-process.md`. Changes to scope, policy semantics, the finding state machine,
proof rules or trust boundaries need a new ADR and updated tests.
