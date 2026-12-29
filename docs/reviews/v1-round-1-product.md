# v1.0 Round 1 — Product & Open-Source Review

Date: 2026-12-29. Reviewer: Product & Open-Source. Scope: v1.0 extension
(`docs/ARCHITECTURE_V1.md`) on top of the v0.1 core.

**Rating: 5/10 — FIX REQUIRED** (not "no further required changes").

## Verification done

Read README, AGENTS, PRODUCT_CHARTER, THREAT_MODEL, UPSTREAM_MAPPING, LICENSE_DECISION,
PROVENANCE, ARCHITECTURE_V1, openapi.yaml, console/README, deploy/README and the
console/deploy/CLI code. Ran `python3 -m aegis --help` and subcommand help, checked
console build artifacts (`console/dist` exists), grepped usage of specialists,
memory, graph and browser code, checked `git check-ignore` for env/secret files,
and cross-checked console API calls with Go routes. I did not rerun the test suites
or click through the console in a browser.

The engineering work is substantial and mostly real: the Go control plane,
PostgreSQL + outbox, worker, React console, OS namespace sandbox, R2/R3 tools,
Ed25519/encryption, remediation/retest, MCP, skills, baseline, watch, and CLI
commands exist and have tests. The product and open-source surface around them,
however, is still the v0.1 story, so users and maintainers are told the opposite
of what the code does.

## Blocker

**B1. README.md is stale and now contradicts the product.**
`README.md:1-40` still calls the project "v0.1 core", lists remediation, LLM
providers, Go/Postgres/React, OS isolation, R2/R3 tools, sessions/MCP/skills,
baseline/watch, auth, encryption, dynamic proof and Ed25519 as "Deferred (not in
v0.1)". It also says "There is no automated fix in v0.1; remediation is manual"
(`README.md:13`), "Baseline suppression is deferred" (`README.md:155`), "Not a
sandbox" (`README.md:170`), "Ed25519 is the planned next step" (`README.md:171`),
and "no built-in agent calls a model" (`README.md:176`). All of these are false or
materially incomplete now. There is no quickstart, command table, exit-code table
or honest "tested vs not verified here" section for: remediation/draft PRs/retest,
`prove`, pause/cancel/resume, watch, baseline, skill, MCP, worker, Go control
plane, Postgres, React console, or encryption. `docs/ARCHITECTURE_V1.md` is not
linked. Why it matters: every user and reviewer who reads the README is misled
about what the deliverable does. Fix: rewrite README for the v1.0 scope with a
status table (works and tested / adapter tested with fake or mock / not verified in
this VM), new quickstarts (CLI lab loop, remediation+retest, R3 proof,
control-plane + worker + console), all new commands and exit codes, and honest
limits (Linux namespaces only, optional psycopg, opt-in evidence encryption,
host scope only, draft PRs never merged, real Neo4j/Docker/K8s/GitHub/live LLM
untested here).

**B2. Governance documents still describe v0.1 and conflict with the repository.**
- `AGENTS.md:3,14` says "Stdlib only. Python 3.12, no new dependencies" while the
  repo now contains Go/Node code and the runtime optionally requires `psycopg`.
  The layout (`AGENTS.md:20-27`) and review loop (`AGENTS.md:30-34`) omit
  `controlplane/`, `console/`, `deploy/`, `migrations/`, `scripts/`, `skills/`
  and the `v1-*` review records. Rule 8 still points at the v0.1 addendum only.
- `docs/PRODUCT_CHARTER.md:32-35,56,60-61,68-70` still says no remediation, no
  R2/R3 tools in the default set, gate G3 not met, G8 not started, no OS sandbox,
  Ed25519 "next step" and HMAC-only.
- `docs/THREAT_MODEL.md` still says "no LLM sees target content" (`:44`), "v0.1
  is not a sandbox" (`:55`), and lists LLM/sandbox as future (`:50,65-69`). It
  has no analysis of R2/R3 proof actions, namespace-sandbox escape, LLM prompt
  injection via target data, MCP external servers, skill-pack trust, control-plane
  auth/RBAC/SSE/GraphQL, PostgreSQL trust boundary, evidence encryption key
  handling or draft-PR tokens.
- `docs/UPSTREAM_MAPPING.md:3-39` still marks all new capabilities Deferred.
Why it matters: these are the instructions and security claims maintainers and
operators rely on; they are now wrong in a safety-relevant direction. Fix: update
all four documents (or add an explicit "v1.0 supersedes v0.1 statements" section)
and link `docs/ARCHITECTURE_V1.md`; update AGENTS rules to "stdlib core, optional
adapters, Go/Node subprojects", key schemes, sandbox, and review-loop paths.

## High

**H1. Third-party licence and provenance records are missing.**
`docs/LICENSE_DECISION.md:23,29` and `docs/PROVENANCE.md:33-35` still say there are
no third-party dependencies and that Ed25519 needs an external dependency. The
tree now ships/depends on: `psycopg[binary]` (LGPL-3.0-only, optional runtime in
the worker image), `pgx/v5` and its transitive modules (MIT/BSD-3), `graphql-go`
(MIT), `golang.org/x/crypto` (BSD-3), React/react-dom/Vite/@vitejs/plugin-react
(MIT), TypeScript (Apache-2.0), `pgvector/pgvector:pg16` (PostgreSQL licence),
`nginxinc/nginx-unprivileged` (BSD-2), plus the pure-Python Ed25519/ChaCha20 code
(no external dependency, but not constant-time). There is no `THIRD_PARTY_NOTICES`
or dependency ledger. Why it matters: Apache-2.0 redistribution with LGPL and
other third-party components needs notices and provenance for an open-source
project. Fix: add a dependency/licence table (including lockfile references) to
`docs/PROVENANCE.md` or `THIRD_PARTY_NOTICES.md`, update `LICENSE_DECISION.md`
(Ed25519 is implemented in `aegis/crypto.py`; state the pure-Python caveat), and
note the images/toolchains used by deploy. Optionally resolve the still-UNPINNED
upstream commit SHAs in `docs/pinned-sources.lock` or state that no upstream code
was imported.

**H2. `.gitignore` does not ignore `.env` or `deploy/secrets/`, contrary to
`deploy/README.md:51-52`.**
`deploy/README.md:52` says "`.gitignore` excludes key files, `.env`, and the
secrets directory". `git check-ignore` confirms only `*.key` is ignored; `.env`,
`deploy/.env`, `deploy/secrets/` are not. An operator following the Compose
instructions (`deploy/README.md:30`) can commit passwords. Fix: add `.env`,
`deploy/.env`, `deploy/secrets/`, `publisher.key`, `.publisher.pub`, and generated
skill trust files to `.gitignore`, and test it.

**H3. Several requested features are library-only adapters with no user-facing
path and no documentation of that status.**
- Semantic memory: `SQLiteMemoryStore`, `PgVectorMemoryStore` and
  `summarize_chain` in `aegis/memory.py` are referenced nowhere outside that file
  and tests. No CLI, agent, worker or control-plane route uses memory.
- Neo4j / graph: `GraphRepository` and `Neo4jSync` in `aegis/graph.py` are not used
  outside `graph.py` and tests; the Go control plane builds its own graph.
- LLM specialists: only `PlanSpecialist` is reachable (`aegis/cli.py:1046`, `plan
  --llm`). `TriageSpecialist` and `PatchSpecialist` are unused by any command or
  workflow.
- Browser sessions: `browser.session` only works when an external `BROWSER_DRIVER`
  executable implements a custom JSON protocol (`aegis/sessions.py:29-33,334-339`);
  no driver is shipped. With default configuration the tool always returns
  `BROWSER_UNAVAILABLE`.
- Neo4j and GitHub draft PRs were tested only against fakes, and PostgreSQL was
  tested against `pgserver`; that is acceptable if stated, but nothing in README
  says so.
Why it matters: a user who asked for these capabilities cannot invoke memory or
Neo4j at all, cannot use triage/patch specialists, and cannot use a browser without
writing an undocumented driver. Fix: either add small user-facing entry points
(`aegis memory add/search`, `aegis graph export/sync`, `aegis triage --llm`, and a
minimal real browser driver or a clear "bring your own driver" doc), or state
explicitly in README that these are optional adapters not wired into the default
workflow, with exact invocation examples for the ones that are reachable.

**H4. No ADR for the v1.0 architecture, and ADR-0004 now contradicts the tree.**
`docs/adr/` still ends at 0009. `docs/adr/0004-sqlite-documents-not-postgres.md`
explains why v0.1 used SQLite, while v1.0 ships PostgreSQL, a Go control plane, an
outbox/queue, a React console, optional dependencies, a pure-Python crypto
implementation, namespace sandboxing, evidence encryption, and R3 proof. Why it
matters: the charter says changes to scope/policy/state need an ADR
(`docs/PRODUCT_CHARTER.md:77`), and these are major architecture and trust
decisions. Fix: add ADRs (e.g. 0010 optional adapters + Go/Postgres/React control
plane; 0011 pure-Python Ed25519/AEAD; 0012 namespace sandbox and R2/R3 proof;
0013 remediation/retest/draft PR policy) and link them from README/ARCHITECTURE_V1.

## Medium

**M1. No UI or documented CLI path for starting runs, creating users, or issuing
API tokens.**
The console has no run-creation form; it tells the user to call
`POST /api/v1/runs` (`console/src/views/Runs.tsx:84`). There is no Users/Tokens
view (`console/src/components/Layout.tsx:5-13` lists dashboard, runs, findings,
approvals, graph, coverage, remediations). Multi-user auth exists only via the
bootstrap admin environment variables and raw API calls; `deploy/README.md` shows
no curl examples for `POST /api/v1/users` or `/tokens`. Fix: add small console
forms for run enqueue and user/token management (operator/admin roles), or add a
documented CLI/curl quickstart; at minimum explain that run creation requires an
approved RoE document and how to get one from `aegis scope init/approve`.

**M2. Version identity is inconsistent.**
`aegis 0.1.0` (`aegis/__init__.py:4`), README title, e2e/schemas say v0.1, while
console package/Go images/skill-compat say `1.0.0`, and `docs/ARCHITECTURE_V1.md`
describes a v1.0 extension. Decide the release version (1.0.0 or 0.2.0), update
`__version__`, README, image tags, schema references and skill compatibility, and
run tests after the bump.

**M3. Onboarding docs for new workflows are absent.**
`schema/openapi.yaml` and `console/README.md` exist, but README/quickstart never
shows the control-plane/worker/console flow, the R3 proof flow (two prepared
actions, two strong approvals), encryption-at-rest verification, baseline
suppression, signed skill packs, MCP, watch mode, or the new exit codes. The CLI
help is good, but users must discover everything from `--help`. Fix: add short,
copy-pasteable sections (lab loop with `remediate --publish local` and `retest`;
`prove prepare`/`approve --strength strong`/`prove execute`; `worker`; console
login; memory/graph adapter status; untested integrations list).

**M4. Observability docs overstate control-plane OTLP coverage.**
`deploy/README.md` explains `OTEL_EXPORTER_OTLP_ENDPOINT` for the worker/CLI and
the Grafana dashboard for Go Prometheus metrics, which is mostly accurate, but it
does not state that the Go control plane itself emits no OTLP spans (only
`/metrics` + request logs). Clarify this and add a sample Prometheus scrape
config note; the Go `metrics` endpoint is not a complete OTLP replacement.

**M5. Skills example is an unsigned template with an all-zero publisher key and
no end-user documentation.**
`skills/examples/aegis-baseline/skill.json` has `publisher_public_key` all zeros
and no `skill.sig`; `scripts/sign_example_skill.py` exists, but README does not
explain signing, trust files, or that a skill is data-only. Add a short skills
section or `skills/README.md` and ensure generated trust/key files are ignored by
git (see H2).

**M6. The React console has still not been viewed in a browser against a live
control plane.**
`console/README.md` admits this. Build, typecheck, unit test and the full-stack API
smoke pass (console index is served), and the API calls match the Go route shapes,
but usability/accessibility/visual defects remain unverified. Before calling the
UI done, run one browser session against the Compose/full-stack setup and check
login, dashboard, agent tree, findings actions, approvals, and remediation diff
rendering. (This is an unverified state, not a proven defect.)

## Low / Notes

- `examples/roe.lab.json` expires 2026-12-30; document that examples must be
  regenerated with `scope init` for the current date.
- `docs/review-process.md` only describes the v0.1 round structure; update it for
  the v1 review files (`v1-round-N-*.md`) and the new ownership split.
- The v0.1 CI example in README stops at `run`/`evidence verify`; add the
  control-plane/worker/console smoke and baseline/encryption options after the
  README rewrite.
- `deploy/` clearly states images/manifests were not built or applied to a cluster;
  keep that wording in README too.
- `aegis/graph.py` Neo4j sync and `aegis/forge.py` GitHub draft PR both sanitize
  errors and use loopback/mocked tests; state "tested against a loopback fake, not
  a live service" wherever they are mentioned.

## Verdict

**FIX REQUIRED.** The build is real, but the product/docs/licensing layer does not
yet match it. Fix B1–B2 and H1–H4, address M1–M6, then request re-review.
