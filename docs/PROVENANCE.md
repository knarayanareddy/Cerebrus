# Provenance Ledger

Date: 2027-01-01. Every module in this repository is new code written
for Cerebrus — AEGIS. The v0.1/v1.0 baseline was written against
`docs/ARCHITECTURE_MVP.md`, its addendum and `docs/ARCHITECTURE_V1.md`; the
v2 waves extend it against `docs/ARCHITECTURE_V2.md` and
`docs/ARCHITECTURE_V4.md`; V3 Wave 1 and Wave 2 add proof/audit/runtime changes
against `docs/ARCHITECTURE_V3_ADDENDUM.md`. No upstream source file, prompt, or
skill was copied.

The AEGIS brief (`roadmap-app/src/data.ts`, `roadmap-app/src/utils/brief.ts`), the two
attached v2 technical review reports dated 2026-12-29 (ZIPs
`cerebrus-technical-review-and-comparison*.zip`; external attachments, not part of this
repository), the two review dashboards dated 2026-12-31 (external attachments used
only as `docs/ROADMAP_V3.md` input), the three review dashboards dated 2027-01-01
(external ZIPs used only as `docs/ROADMAP_V4.md` input), and the public
documentation of Decepticon, PentAGI, ARTEX and Strix were used as design input.
Design ideas are not code reuse.
Upstream snapshots are pinned by commit SHA in `docs/pinned-sources.lock`, observed
together with `git ls-remote` at 2026-12-29T23:17:26Z (Decepticon `4a2fe170`, PentAGI
`bfe9bf15`, ARTEX `8afbb505`, Strix `0477eb6d`). No upstream code, prompt, or skill was
imported. A pinned SHA records the compared baseline in `docs/UPSTREAM_MAPPING.md`; it
does not mean the whole upstream tree was reviewed. The default branch is a moving ref;
the pin is a timestamped snapshot. Run `python3 scripts/check_pin_drift.py` to report
drift without changing the lock. ARTEX is AGPL-3.0 and stays semantics-only.

Verification evidence (2027-01-01): base commit `b0c8565` GitHub Actions CI run
[52787951375](https://github.com/knarayanareddy/Cerebrus/actions/runs/52787951375)
passed all 11 jobs; Security runs 52787951753 and 52955145272 passed; scheduled
live-adapter run 52950928832 skipped live checks because no secrets were configured.
The V3 Wave 1 implementation head `fb31356` (draft PR #8) passed CI run
[53009034862](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034862)
(all 11 jobs including PostgreSQL concurrency/append-only tests, Docker, Compose,
Kind and Playwright E2E) and Security run
[53009034779](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034779);
see `docs/reviews/v3-wave-1-ci-verification.md`. Verified V3 Wave 2 code snapshot:
tree `ae8faad1` at head `1f3d3b64` (local `b4b80d18`) passed CI run
`53143927342` (all 11 jobs) and Security run `53143927358` (4 jobs).
Documentation-only commits keep Wave 2 code unchanged; later V4 commits modify
code and are not covered by that historical CI snapshot (see `docs/ROADMAP_V4.md`
and V4 review records); the branch's current head and its runs are in branch
history (`git ls-remote origin refs/heads/freebuff/186f5358ba4d2835c4843a04`
for the current V4 branch and its GitHub Actions runs; historical Wave 2 base
branch `freebuff/production-roadmap` is not the current head).
Local VM Docker/kind/Playwright, native crypto/positive TLS MITM, real tool
binaries/browser driver and live provider/GitHub/Neo4j checks are not the
verification record; see `README.md`, `docs/RELEASE.md`, `docs/EVALUATION.md` and
`docs/UPSTREAM_MAPPING.md`. No production-ready, comparative parity or
"better than all four" claim exists; only a local smoke benchmark result is
published.
Third-party libraries and images are listed in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## Core module ledger (v0.1 + v1.0 baseline; extended in the v2/v3 ledger below)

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

## v2/v3 module ledger (Wave 1–4 and V3 additions)

These modules and artifacts were added or materially extended after v1.0. All are
original clean-room code; upstream projects are design references only. ARTEX is
AGPL-3.0 and stays semantics-only (no code copied).

| File/area | Purpose / v2–v3 change | Design inputs and inspiration | Reuse status |
|---|---|---|---|
| `aegis/planner.py`, `aegis/frontier.py` | Durable goals/facts, deterministic intents ("autonomous engine" is a deterministic state machine with 0 LLM calls by default), leases/fences, cross-process capability checks, durable audit-gap markers | `ARCHITECTURE_V2.md`/ADR-0014; PentAGI durable state, ARTEX graph/frontier semantics | Clean-room (v3 audit/frontier flow per V3 addendum) |
| `aegis/proof_harnesses.py` | Per-class proof plugin contracts (`aegis-proof-v2`), reversible loopback investigation harnesses, non-impact caps | Brief proof validation; `ARCHITECTURE_V4.md` V2-11; V3 addendum V3-01 | Clean-room |
| `aegis/static_analysis.py` | Python AST static rules (`AEGIS-AST-*`) | Standard-library `ast`; Strix/Decepticon SAST idea | Clean-room |
| `aegis/tool_manifests.py` | Pinned Nuclei/sqlmap/Semgrep/nmap wrappers with strict argv/version checks | PentAGI/Decepticon tool containers (idea); upstream tool CLIs are external binaries | Clean-room |
| `aegis/proxy.py`, `aegis/api_intake.py` | Loopback recording forward proxy with partial `CONNECT` TLS MITM (V3 Wave 2: ephemeral CA, needs native `cryptography`, fails closed; positive TLS handshake unverified locally); JSON OpenAPI/Swagger/Postman intake | ARTEX proxy semantics (AGPL, semantics only); Strix API intake idea | Clean-room |
| `aegis/tool_parsers.py`, `aegis/taint_analysis.py` | Versioned fail-closed Nuclei/sqlmap/Semgrep/nmap parsers (`aegis-tool-parser-v1`) with fixtures/dedup/provenance; stdlib Python taint rules | Tool output formats (public docs); OSCP/taint analysis idea | Clean-room |
| `aegis/proof_harnesses.py` (V3 Wave 2) | `aegis-proof-v2` caps weak harnesses; loopback-only impact-capable `idor_two_account` and `ssrf_callback` on the pinned lab fixture; fixture-hash/principal/origin binding | V3 review findings; original proof-lab harnesses | Clean-room |
| `aegis/sessions.py`, `aegis/supervisor.py`, `aegis/memory.py`, `aegis/graph.py` | Session chunks/browser driver protocol (handoff digests, operator takeover records; no PTY/tmux daemon), stall/budget supervision, versioned advisory memory (hashed 64-dim fallback by default, not real semantic embeddings), graph anchors/Neo4j sync | Brief session requirements; PentAGI Mentor/Reflector and memory; ARTEX graphs | Clean-room |
| `aegis/gateway.py`, `aegis/providers.py`, `aegis/specialists.py` | Tiered model gateway, loopback-tested providers, untrusted specialists | Decepticon tiered routing; PentAGI providers/search (ideas only) | Clean-room (live providers unverified) |
| `aegis/egress.py`, `aegis/tools_active.py`, `aegis/retest.py`, `aegis/forge.py`, `aegis/remediation.py`, `aegis/evidence.py` | Pinned-IP/redirect egress, active probe/lab proof, behavioral pre/post regression gate, idempotent draft PRs, clean retest, retention/encryption extensions | ARTEX egress/finding/evidence semantics (AGPL, semantics only); Strix autofix idea; Decepticon patcher idea; brief Phase 08/10 | Clean-room |
| `aegis/outbox.py`, `aegis/pgstore.py`, `aegis/worker.py`, `aegis/runner.py`, `aegis/coverage.py`, `aegis/store.py` | Job fencing/idempotent outbox/atomic_change/audit gaps, worker leases, truncation/coverage accounting, run manifest audit fields | Brief durable state; `ARCHITECTURE_V2.md`/`ARCHITECTURE_V4.md`; V3 addendum V3-07; PentAGI queue idea | Clean-room |
| `migrations/0002_job_fence.sql`, `0003_planner.sql`, `0004_identity.sql`, `0005_audit_gaps_append_only.sql` | Job fence/idempotency tables, planner/proxy/browser state, identity/MFA columns, append-only audit-gap guards | Brief/v2 contracts; PostgreSQL/ADR-0014; V3 addendum | Original SQL |
| `benchmarks/**`, `releases/benchmarks/**` | Evaluation runner/contract schema/publisher and frozen local smoke result | Brief evaluation goal; v2 review recommendations; `docs/EVALUATION.md` (`aegis-eval-v1`) | Clean-room |
| `fuzz/**`, `security/**` | Bounded fuzz runner/corpora/crash policy, exception registry and coverage thresholds | Brief adversarial QA; v2 review recommendations | Clean-room |
| `controlplane/**`, `migrations/**` | Go REST/SSE/GraphQL control plane, auth/RBAC/MFA/SSE tickets/metrics/tenant filters; job fencing/atomic approvals | Brief control-plane shape; PentAGI API idea; v2 Wave 2–4 contracts | Clean-room |
| `console/**`, `tests/e2e/**` | React console, SSE ticket stream hook, approvals/findings/runs/remediation views, Playwright E2E and loopback fake control plane | Brief UI scope; Strix/ARTEX UI idea; v2 contracts | Clean-room |
| `deploy/**` | Dockerfiles, Compose, Kubernetes/kind manifests, observability/TLS examples, draft proxy/browser/tool container manifests | Brief deployment requirements; v2 Wave 2–4 and V3 contracts | Clean-room (container builds/drills verified only in CI where recorded; draft proxy/browser/tool images unbuilt/unverified locally) |
| `scripts/**`, `schemas/**` | Smoke/drill/release/retention/rotation/live-adapter/pin-drift scripts, OpenAPI/JSON Schemas (including run manifest) | Brief/v2 contracts; V3 addendum | Clean-room |
| `docs/**`, `tests/**` (v2/v3 additions) | Architecture/threat/review/provenance/operations docs and v2/v3 tests/fixtures | Original; v2 review ZIPs (2026-12-29) and V3 review dashboards (2026-12-31) as design input | Clean-room |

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
