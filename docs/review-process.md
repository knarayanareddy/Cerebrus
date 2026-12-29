# Review process

Cerebrus was built with an expert-panel review loop for v0.1 and again for the v1.0
extension. This file covers both and the new ownership split.

## Roles

Reviewers (three independent personas, same for v0.1 and v1.0):

- **Security Architecture Reviewer** — trust boundaries, policy bypass, egress, secret
  handling, crypto and key handling, approvals, sandbox, proof, LLM/data policy, prompt
  injection, MCP/skills, control-plane auth/RBAC, injection.
- **Correctness & Assurance Reviewer** — evidence chain, finding lifecycle, proof levels,
  coverage, remediation/retest correctness, job leases, outbox, limits, exit semantics,
  test quality, fake-vs-live honesty.
- **Product & Open-Source Reviewer** — licensing, provenance, scope honesty, version and
  docs consistency, developer onboarding/UX, console usability, deployment docs, CI.

Implementers (v0.1): disjoint file ownership — core policy spine (A), evidence + findings
(B), runtime tools + agents (C), delivery runner/CLI/viewer/lab/README (D), governance docs
(E).

Implementers (v1.0), Wave 1 and Wave 2:

- **Identity** — `aegis/crypto.py`, `roe.py`, `scope.py`, `policy.py`, `broker.py`, approvals.
- **Execution** — `aegis/sandbox.py`, `sessions.py`, `tools_active.py`, `proof.py`, `egress.py`.
- **Remediation** — `aegis/remediation.py`, `forge.py`, `retest.py`, `findings.py` fix-ups.
- **Reasoning** — `aegis/providers.py`, `gateway.py`, `specialists.py`, `memory.py`, `graph.py`.
- **Data** — `aegis/pgstore.py`, `outbox.py`, `worker.py`, `migrations/`.
- **ControlPlane** — `controlplane/` Go API, auth/RBAC, jobs, SSE, GraphQL.
- **Delivery** — `cli.py`, `runner.py`, `report.py`, `baseline.py`, `watch.py`, `skills.py`,
  `mcp.py`, `telemetry.py`.
- **FrontendDeploy** — `console/`, `deploy/`, `scripts/`, `schemas/openapi.yaml`.
- **Fix round 1 agents:** TrustFix (core trust fixes), PlatformFix (Python CLI/worker/adapters),
  GoFix, ReasoningFix, DeliveryFix, FrontendFix.

Orchestrator: owns `aegis/models.py`, the contract `docs/ARCHITECTURE_V1.md`, merges,
runs full verification between rounds, rewrites shared governance docs, and resolves
conflicts.

## Loop

1. **Contract.** Orchestrator writes `docs/ARCHITECTURE_V1.md` (binding) and the fix brief.
2. **Implementation.** Implementer agents build v1.0 against the contract, with disjoint
   files, and run their own tests.
3. **Round 1 — adversarial review.** Independent Security, Assurance and Product reviewers
   read code, run commands, and write `docs/reviews/v1-round-1-{security,assurance,product}.md`
   with ratings (1–10), numbered findings (Blocker/High/Medium/Low) and verdicts.
4. **Fix round.** Fix agents address every Blocker/High/Medium finding and the assigned
   Lows; the orchestrator updates docs, the fix record, and tests. Record:
   `docs/reviews/v1-round-N-fixes.md`.
5. **Round 2+ — re-review.** The same three reviewer personas re-check fixes and look for
   new issues, writing `docs/reviews/v1-round-N-{security,assurance,product}.md`.
6. **Stop rule.** The loop stops when all three reviewers state "NO FURTHER REQUIRED
   CHANGES" (optional low notes allowed), or when the orchestrator records a documented cap
   with residual risks listed. Final record: `docs/reviews/v1-loop-summary.md`.

## Records

- v0.1: `docs/reviews/round-0-resolution.md`, `round-1-*.md`, `round-2-*.md`,
  `fix-round-N.md`, `loop-summary.md`.
- v1.0: `docs/reviews/v1-round-1-{security,assurance,product}.md`,
  `v1-round-1-fix-brief.md`, `v1-round-1-fixes.md`, `v1-round-2-*.md`, ...,
  `v1-loop-summary.md`.

## Rules for reviewers and fixers

- Findings must cite files/lines or a reproducible command. Separate proven defects from
  unverified states and optional notes.
- Do not weaken trusted checks, tests, or honesty labels to close a finding.
- Anything not run in this environment (Docker, Kubernetes, live providers, live GitHub,
  live Neo4j, browser driver, console click-through if not done) must be labeled as
  unverified; "tested against a loopback fake" is not "tested live".
- Fixers may edit only their assigned files; shared/core files (`aegis/models.py`, docs)
  stay with the orchestrator.
