# Provenance Ledger

Date: 2026-12-29 (updated for v1.0). Every module in this repository is new code written
for Cerebrus — AEGIS against `docs/ARCHITECTURE_MVP.md`, its addendum, and
`docs/ARCHITECTURE_V1.md`. No upstream source file, prompt, or skill was copied.

The AEGIS brief (`roadmap-app/src/data.ts`, `roadmap-app/src/utils/brief.ts`), the two
attached v2 technical review reports dated 2026-12-29 (ZIPs
`cerebrus-technical-review-and-comparison*.zip`; external attachments, not part of this
repository), and the public documentation of Decepticon, PentAGI, ARTEX and Strix were
used as design input. Design ideas are not code reuse.
Upstream snapshots are pinned by commit SHA in `docs/pinned-sources.lock`, observed
together with `git ls-remote` at 2026-12-29T23:17:26Z (Decepticon `4a2fe170`, PentAGI
`bfe9bf15`, ARTEX `8afbb505`, Strix `0477eb6d`). No upstream code, prompt, or skill was
imported. A pinned SHA records the compared baseline in `docs/UPSTREAM_MAPPING.md`; it
does not mean the whole upstream tree was reviewed. The default branch is a moving ref;
the pin is a timestamped snapshot. Run `python3 scripts/check_pin_drift.py` to report
drift without changing the lock. ARTEX is AGPL-3.0 and stays semantics-only.
Third-party libraries and images are listed in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Core module ledger (v0.1 + v1.0)

| File | Purpose | Upstream inspiration | Reuse status |
|---|---|---|---|
| `aegis/models.py` | Domain models, IDs, timestamps, exit codes, vocabulary | Brief canonical taxonomy; Decepticon OPPLAN vocabulary | Clean-room |
| `aegis/crypto.py` | Pure-Python Ed25519, ChaCha20-Poly1305, HKDF-SHA256, signing keys | RFC 8032/8439/5869 (standards) | Clean-room |
| `aegis/roe.py` | Signed RoE and signed approvals (HMAC or Ed25519) | Decepticon RoE; ARTEX approval semantics | Clean-room |
| `aegis/scope.py` | Host/URL/repo/CIDR scope matching and canonicalisation | ARTEX target gate (semantics only, AGPL) | Clean-room |
| `aegis/egress.py` | Scoped egress decisions, pinned IP, redirect re-check | ARTEX egress/PinnedDialer (semantics only, AGPL) | Clean-room |
| `aegis/policy.py` | Deterministic admission gate and reason catalog | ARTEX intercept rules; brief risk tiers R0–R4 | Clean-room |
| `aegis/store.py` | SQLite documents, append-only events and decisions | PentAGI durable state (idea only); brief Phase 04 | Clean-room |
| `aegis/pgstore.py`, `aegis/outbox.py`, `migrations/0001_init.sql` | PostgreSQL store, atomic approvals, job queue/leases, transactional outbox, pgvector schema | Brief Phase 04 durable state; PentAGI queue (idea) | Clean-room |
| `aegis/redaction.py` | Secret redaction and truncation | Brief evidence/redaction requirements | Clean-room |
| `aegis/evidence.py` | Content-addressed evidence store, encrypted artifacts, bundle verification | ARTEX evidence/traffic binding; Strix outputs | Clean-room |
| `aegis/findings.py` | Finding lifecycle, proof levels, dedup, verification and proof-upgrade rules | ARTEX finding workflow (AGPL semantics); Decepticon Verifier; Strix validation | Clean-room |
| `aegis/coverage.py` | Coverage ledger | ARTEX coverage ledger (semantics only) | Clean-room |
| `aegis/supervisor.py` | Loop, stall and budget supervision | PentAGI Mentor/Reflector/limits; Decepticon budgets | Clean-room |
| `aegis/gateway.py`, `aegis/providers.py`, `aegis/specialists.py` | Optional tiered model gateway, provider adapters, untrusted specialists | Decepticon tiered routing; PentAGI providers | Clean-room (live providers untested here) |
| `aegis/tools.py` | R0/R1 tools: source list/read, static rules, passive HTTP | Strix local developer tools (idea); Decepticon sandbox tools (idea) | Clean-room |
| `aegis/tools_active.py`, `aegis/sessions.py` | R2 active probe, terminal/Python/browser sessions, R3 lab proof tool | Brief tool risk tiers and session requirements | Clean-room |
| `aegis/sandbox.py` | Linux namespace sandbox, rlimits, Docker adapter (unverified) | ARTEX sandbox design (semantics only, AGPL); Linux namespaces | Clean-room |
| `aegis/broker.py` | Single action admission and execution path, atomic approvals | ARTEX intercept gate; Decepticon broker idea | Clean-room |
| `aegis/agents.py` | Deterministic fresh-context specialists | Decepticon specialist roster; Strix agent roles | Clean-room |
| `aegis/proof.py` | Two-action R3 lab proof orchestration | Brief proof validation semantics | Clean-room |
| `aegis/remediation.py`, `aegis/forge.py`, `aegis/retest.py` | Constrained patch worker, draft PR forges, clean retest | Strix autofix idea; ARTEX retester; Decepticon patcher | Clean-room |
| `aegis/memory.py`, `aegis/graph.py` | Advisory semantic memory (SQLite/pgvector), graph export/Neo4j sync | ARTEX graphs; PentAGI pgvector memory | Clean-room |
| `aegis/baseline.py`, `aegis/watch.py`, `aegis/telemetry.py` | Dedup-key baseline suppression, watch loop, OTLP JSON exporter | Brief Phase 09/10 requirements | Clean-room |
| `aegis/skills.py`, `aegis/mcp.py` | Ed25519 data-only skill packs; MCP stdio server/client | Decepticon skills; MCP protocol | Clean-room |
| `aegis/report.py` | SARIF, JSON, Markdown reports (baseline-aware) | Strix SARIF/JSON/CSV outputs (standard formats) | Clean-room |
| `aegis/runner.py`, `aegis/worker.py` | Scan slice, resume, exit codes, queue worker | Strix headless CLI; brief Phase 05/09 | Clean-room |
| `aegis/viewer.py`, `aegis/cli.py`, `aegis/__main__.py` | Loopback viewer and CLI | Strix CLI UX (idea) | Clean-room |
| `controlplane/**` | Go REST/SSE/GraphQL control plane, auth/RBAC, jobs, static console | Brief control plane shape; PentAGI API (idea) | Clean-room |
| `console/**` | React + TypeScript operator console | Brief UI scope; Strix/ARTEX UI (idea) | Clean-room |
| `deploy/**`, `schemas/**`, `scripts/**`, `skills/**` | Deployment and observability configs, OpenAPI/JSON Schemas, smoke scripts, example skill template | Brief deployment and contract requirements | Clean-room |
| `labs/vulnerable_app/app.py` | Deliberately vulnerable lab fixture | Original | Clean-room |
| `docs/*`, `tests/*` | Governance, contracts, JSON Schemas, tests | Original; brief | Clean-room |

## Third-party runtime code and tools

- **Python core:** Python 3.12 standard library only.
- **Optional Python adapter:** `psycopg[binary]` (LGPL-3.0-only) for PostgreSQL/pgvector;
  lazy import, never required by the core.
- **Go control plane:** `pgx/v5`, `puddle`, `pgpassfile`, `pgservicefile`, `graphql-go`,
  `golang.org/x/crypto`, `golang.org/x/text`, `golang.org/x/sync`; versions pinned in
  `controlplane/go.sum`.
- **React console:** React, React DOM, Vite, TypeScript, `@vitejs/plugin-react`, type
  packages; versions pinned in `console/package-lock.json`.
- **Test-only tools:** `pgserver` (PostgreSQL 16.2 + pgvector 0.6.2) and `PyYAML` in the
  local `.tools/venv` (git-ignored, not shipped).
- **Container/observability references:** `pgvector/pgvector:pg16`, `python:3.12-alpine`,
  `node`, `golang`, distroless control-plane runtime, optional `nginxinc/nginx-unprivileged`,
  OpenTelemetry Collector, Prometheus, Grafana. No images are vendored.

See [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) for licences and usage.

## Change rule

When a file is copied or adapted from upstream, update this ledger in the same change with:
upstream URL, commit SHA from `docs/pinned-sources.lock`, licence, copied paths, and the
modifications made. A change without ledger entries must be rejected in review.
