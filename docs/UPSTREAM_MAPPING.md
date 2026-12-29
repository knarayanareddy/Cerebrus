# Upstream Mapping — brief capabilities to v1.0 code

Date: 2026-12-29. Source: capability matrix in `roadmap-app/src/data.ts`. Status values:
**adopted** (works and is tested in this repository), **partial** (core rule implemented;
parts remain limited or untested here), **adapter** (available with a fake-tested or optional
external integration), **deferred** (not built), **rejected** (deliberately not planned for v1).

Cerebrus implements patterns from Decepticon, PentAGI, ARTEX and Strix. It is not a drop-in
replacement for any of them and does not bundle their runtimes.

| # | Capability (brief) | Status in v1.0 | Where | Upstream inspiration |
|---|---|---|---|---|
| 1 | Canonical workflow: Engagement → Objective → Intent → Action | Partial | `aegis/models.py`, `aegis/runner.py`, `aegis/worker.py`, Go store | Decepticon OPPLAN, PentAGI workers, ARTEX exploration graph (idea) |
| 2 | Authorization and scope: signed RoE + enforcement | Adopted | `aegis/roe.py`, `aegis/scope.py`, `aegis/policy.py`, `aegis/egress.py`, `aegis/broker.py`, `aegis/crypto.py` | Decepticon RoE, ARTEX target gate and egress |
| 3 | Execution isolation: workers, brokered tools, default-deny egress | Partial | `aegis/sandbox.py` (Linux namespaces), `aegis/sessions.py`, `aegis/tools_active.py`, `aegis/broker.py`; Docker adapter unverified | Decepticon planes, ARTEX sandbox, Strix sessions |
| 4 | Knowledge and memory: graphs + evidence; pgvector optional | Adapter/partial | `aegis/store.py`, `aegis/evidence.py`, `aegis/coverage.py`, `aegis/pgstore.py`, `aegis/outbox.py`, `aegis/memory.py` (SQLite + pgvector), `aegis/graph.py` (Neo4j fake-tested), `migrations/0001_init.sql` | ARTEX graphs, PentAGI memory |
| 5 | Evidence and findings: hash-bound artifacts, verification levels, SARIF/JSON | Adopted | `aegis/evidence.py` (optional encryption), `aegis/findings.py`, `aegis/report.py`, `aegis/baseline.py` | ARTEX evidence, Strix outputs |
| 6 | Agent supervision: fresh context, loop/stall detector, OPPLAN | Partial | `aegis/supervisor.py`, `aegis/agents.py`, `aegis/specialists.py` (LLM helpers), `aegis/proof.py` | PentAGI Mentor/Reflector, Decepticon specialists |
| 7 | Model abstraction: tiers, failover, circuit breakers, budgets | Adapter | `aegis/gateway.py`, `aegis/providers.py` (OpenAI-compatible, Anthropic, Ollama; loopback HTTP tests), `aegis/specialists.py`; RoE data policy enforced; no live provider tested here | Decepticon model tiers, PentAGI providers |
| 8 | Interactive tooling: terminal, browser, Python sessions | Partial/adapter | `aegis/sessions.py`, `aegis/tools_active.py`; browser needs `BROWSER_DRIVER` (not shipped) | Decepticon terminals, Strix browser/Python sessions |
| 9 | Operator experience: CLI, React console, viewer, REST + SSE, GraphQL | Adopted/partial | `aegis/cli.py`, `aegis/viewer.py`, `controlplane/` (REST/SSE/GraphQL, auth/RBAC), `console/` (React/Vite); console not browser-clicked in this VM | Strix CLI/viewer, ARTEX approvals UI, PentAGI API |
| 10 | Fix and verification: patch branch → tests → human PR → clean retest | Partial | `aegis/remediation.py`, `aegis/forge.py`, `aegis/retest.py`; deterministic fixers for 4 rule classes; local and GitHub draft PRs (fake-tested); never merges | Strix autofix idea, ARTEX retester, Decepticon patcher |
| 11 | Scale and extensibility: Postgres queue, signed capability packs, allowlisted MCP | Partial/adapter | `aegis/pgstore.py`, `migrations/`, `aegis/worker.py`, `aegis/skills.py`, `aegis/mcp.py`, `deploy/k8s/`; Docker/K8s unbuilt here | PentAGI queue, Decepticon skills, Strix MCP |

## Deferred or unverified in v1.0 (explicit, not hidden)

- Live external services: real LLM provider keys, real GitHub repository draft PR, real Neo4j
  server, real browser driver, real OTLP backend, Docker image builds, Kubernetes cluster
  deployment. These code paths exist and are tested against loopback fakes or structurally.
- Benchmark/evaluation corpus, chaos/restart drills, backup/restore drills, staged rollout
  tiers, incident runbooks (brief Phases 10–11).
- Issue-tracker and chat notifications/webhooks (brief Phase 09).
- Seccomp/AppArmor/gVisor or VM isolation and a separate egress sidecar; the shipped sandbox
  is Linux user/mount/PID/net/IPC/UTS namespaces plus chroot and rlimits.
- Port-level scope, external identity provider/MFA, multi-tenant control-plane hosting.
- LLM-driven patch application: `PatchSpecialist` exists as a library helper, but only the
  constrained deterministic fixers are auto-applied and verified.
- General-purpose autofix beyond the four narrow rule classes.
- `browser.session` without a user-supplied driver.

## Rejected for v1

- Autonomous internet-wide discovery and third-party targeting.
- Default post-exploitation, persistence, C2, credential dumping, evasion, or destructive
  testing; real-data exfiltration.
- Self-approval, self-merge, or self-deployment by agents.
- Treating model confidence or rule severity as verified proof.
- Dynamic proof against anything other than the pinned lab fixture.
