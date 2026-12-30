# AGENTS.md — rules for coding agents in this repo

This repository is **Cerebrus — AEGIS v1.0**, an authorized, evidence-first assessment platform/tool.
Read `docs/PRODUCT_CHARTER.md`, `docs/THREAT_MODEL.md`, `docs/ARCHITECTURE_MVP.md` with its
`docs/ARCHITECTURE_MVP_ADDENDUM.md`, and the binding v1.0 contract `docs/ARCHITECTURE_V1.md`
before you change code.

## Non-negotiable rules

1. **Authorized use only.** Tests and examples use the local lab (`labs/vulnerable_app`) or loopback servers. Never point tools at real external hosts.
2. **Policy before tools.** Every tool action goes through `ActionBroker.execute` and `policy.evaluate_action`. Do not add a path that calls a tool handler directly.
3. **Fail closed.** Unknown tools, malformed actions, bad signatures, invalid RoE data, parse errors, missing trust anchors, missing sandbox support and audit-write failures must deny or error, never allow.
4. **Evidence before severity.** Agents create findings only at `OBSERVED`. `VALIDATED` needs an independent Verifier actor, new evidence from a different action, and proof `>= REPRODUCED`. `IMPACT_DEMONSTRATED` (`record_proof`) is checked in the trusted layer: only trusted proof tools (`proof.lab_demo` and Wave 3 `proof.harness`), two distinct proof actions and actors, valid evidence, `impact_demonstrated: true`, `cleanup: sandbox_destroyed`, matching rule/asset/finding. Never weaken this in trusted code.
5. **No secrets in findings, observations, reports, logs, renders, model prompts/audits or telemetry.** Redact first (`aegis/redaction.py`). Raw evidence stays in `raw/` only. Encrypt evidence at rest when the operator asks (`--encrypt-evidence`).
6. **Trusted code owns identity.** Do not accept caller-supplied dedup keys, approval flags, environment-match booleans, `roe_verified` booleans, proof claims or trust flags. The signed RoE `external_model_content` policy is enforced by the gateway, not by callers.
7. **Stdlib core, optional adapters.** Python 3.12 standard library only for the `aegis/` core. Optional adapters may import `psycopg` lazily when present and must fail closed with a clear error when missing (`aegis/pgstore.py`, worker, `PgVectorMemoryStore`, `--store-dsn`). Go (`controlplane/`) and Node (`console/`) are separate subprojects with their own lockfiles. Do not add Python runtime dependencies to the core.
8. **Do not edit `aegis/models.py`** unless the change is a deliberate contract change, documented in the addendum or `docs/ARCHITECTURE_V1.md` with an ADR when it changes trust semantics.
9. **Tests.** `python3 -m unittest discover -s tests -t .` must pass. PostgreSQL tests must also pass under `.tools/venv/bin/python` when the test venv is available (`tests.test_pgstore`, `tests.test_outbox`, `tests.test_memory`). Go tests: `go test ./...` under `controlplane/`. Console: `npm run typecheck`, `npm test`, `npm run build` under `console/`. Add a test for each behavior change. Do not delete or weaken tests to make a change pass.
10. **Sandbox and approvals.** R2/R3 execution goes through the OS sandbox (`aegis/sandbox.py`, fail closed) or a stronger adapter. R2/R3 actions need signed single-use approvals bound to the action hash, tenant, engagement and RoE revision; R3 needs `strong`. Draft PRs only: never merge, deploy, push to protected/base branches or change review status.
11. **Honest claims.** State what works, what failed and what you did not check. Do not describe the tool as autonomous exploitation, undetectable, guaranteed, tamper-proof or enterprise-grade. Label adapters tested against fakes and anything not run in this environment (Docker, Kubernetes, live providers, live Neo4j/GitHub, browser driver).

## Repo layout

- `aegis/` — Python package (core policy/evidence/runtime + crypto, sandbox, R2/R3 tools, proof, remediation/forge/retest, providers/gateway/specialists, memory/graph, Postgres store/outbox/worker, CLI)
- `controlplane/` — Go control plane (REST/SSE/GraphQL, PostgreSQL, jobs, auth/RBAC, serves `console/dist`)
- `console/` — React + TypeScript + Vite operator console
- `migrations/` — PostgreSQL 16 + pgvector schema
- `labs/vulnerable_app/` — deliberately insecure lab (never deploy)
- `skills/` — example signed skill-pack template (data only)
- `deploy/` — Dockerfiles, Compose, Kubernetes manifests, OTLP/Grafana/Prometheus configs
- `scripts/` — smoke tests (`full_stack_smoke.py`, `pg_smoke.py`) and example skill signing
- `tests/` — Python unittest suite (Go tests live under `controlplane/`)
- `schemas/` — OpenAPI 3.1 and JSON Schemas
- `docs/` — charter, threat model, architecture contracts, ADRs, provenance, review reports
- `roadmap-app/` — the architecture brief that guided the work (reference only)

## Review loop

Expert reviewers write `docs/reviews/<scope>-round-N-*.md` (v0.1: `round-N-*`; v1.0:
`v1-round-N-*`). Implementers fix every blocker/high/medium item and record the fix in a
`fix-round-N` or `v1-round-N-fixes` file. The loop stops when the reviewers report no further
required changes. See `docs/review-process.md`.
