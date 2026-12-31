# Upstream Mapping — patterns, pins, and v1.0 status

Date: 2026-12-29. Sources: the capability matrix in `roadmap-app/src/data.ts`, the
two attached v2 technical review reports dated 2026-12-29 (ZIPs
`cerebrus-technical-review-and-comparison*.zip`; external attachments, not part of this
repository), and the pinned upstream snapshots below. Full upstream trees were not
reviewed; the document paths used are listed in `docs/pinned-sources.lock`.

Cerebrus implements patterns from Decepticon, PentAGI, ARTEX and Strix. It is not a
drop-in replacement for any of them and does not bundle their runtimes. No upstream
code, prompt, or skill was copied; see `docs/PROVENANCE.md`.

## v2 status (2026-12-31) — read with the v1.0 matrix below

The capability matrix below is the **v1.0 baseline snapshot** (pinned upstream sources
as of 2026-12-29). It is not rewritten here; the ordered v2 work and its status are
tracked in `docs/ROADMAP_V2.md` and the v2 contracts (`docs/ARCHITECTURE_V1.md`,
`docs/ARCHITECTURE_V2.md`, `docs/ARCHITECTURE_V4.md`). Status after Wave 4:

- **Wave 1 (V2-01, V2-02, V2-05):** closed; truth/positioning, evaluation contract and
truncation visibility delivered.
- **Wave 2 (V2-03, V2-04, V2-06):** closed with caps; job fencing/idempotency, crypto/
sandbox/evidence/port-scope hardening, release/CI/deploy assets delivered. GitHub
Actions CI run [52787951375](https://github.com/knarayanareddy/Cerebrus/actions/runs/52787951375)
on main `b0c8565` passed all 11 jobs, including Docker image builds, Compose smoke,
Kind smoke, PostgreSQL tests, native-crypto parity and Playwright E2E; Security runs
[52787951753](https://github.com/knarayanareddy/Cerebrus/actions/runs/52787951753) and
[52955145272](https://github.com/knarayanareddy/Cerebrus/actions/runs/52955145272)
passed. Local VM Docker/kind/Playwright and real-host upgrade/rollback/backup/restore
drills remain unverified; the release workflow has no runs yet.
- **Wave 3 (V2-07..V2-10):** closed at round 3 of the critic loop with caps; durable
planner/frontier/graph state, optional autonomous engine, versioned memory, recording
forward proxy, draft browser manifest, pinned tool manifests and reversible proof
harnesses delivered. Not a MITM/TLS proxy; no PTY/tmux containers or operator browser
take-over; in-band canary only; memory benchmark not run. PostgreSQL/Docker/Playwright
jobs are verified in GitHub Actions CI (run 52787951375 on `b0c8565`); live services/
providers/GitHub/Neo4j remain unverified locally (scheduled live-adapter run 52950928832
was skipped because no secrets were configured).
- **Wave 4 (V2-11..V2-15):** implemented with explicit caps recorded in
`docs/ROADMAP_V2.md`, `docs/ARCHITECTURE_V4.md`, `docs/OPERATIONS.md`,
`docs/SUPPLY_CHAIN.md`, `docs/DRILLS.md` and `docs/BENCHMARKS.md`: per-class proof
plugin contracts and AST-class static rules (V2-11), frozen local evaluation result
publishing (V2-12), SSE stream tickets/metrics protection/tenancy tests and data
retention/key-rotation tooling (V2-13), fuzz/race/coverage/supply-chain/upgrade checks
(V2-14) and local SQLite chaos/scale drills (V2-15).

**Published evaluation result (local smoke only):**
`releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json`, source commit
`3872c3bb44269e07f0006b99e4bfe01f73ad271d` (clean tree), SHA-256
`56c2f35e66ffe252b8ece8715d7c5e25ac6c368a0874fd8903a41f12d3045cad`
(blind: 2 passed, 1 unsupported, 0 failed/incomplete/error; hinted: 1 passed).
This is a deterministic local fixture contract result, **not** a comparative result. Reference-project
baselines (Decepticon, PentAGI, ARTEX, Strix) and the XBOW 104-challenge track were
**not run**; no parity, comparative or XBOW score is claimed. Live GitHub draft PR
publish (V2-11), live PostgreSQL/pgvector multi-worker scale drills and real-host
Docker/Kubernetes drills (V2-13..V2-15), the release workflow (no runs yet) and live
provider/browser/tool binaries remain **unverified** in this environment. GitHub
Actions CI run 52787951375 on `b0c8565` verified image builds, Compose, Kind,
PostgreSQL, console and Playwright E2E; scheduled live-adapter run 52950928832 was
green only because no secrets were configured (log: `No live adapter secrets
configured; skipping live checks.`). OIDC/SAML and MFA limits are recorded in
`docs/OPERATIONS.md`.

## Pinned comparison baseline

Every reference row below carries a pinned commit SHA; the capability matrix cites
repo files/tests or a documented absence, and unverified live rows stay labeled.
Pins were observed together with `git ls-remote <url>.git HEAD refs/heads/main` at
2026-12-29T23:17:26Z (UTC) from this workspace. A pin records the snapshot used for
comparison, not a code copy. The upstream default branches are moving refs: run
`python3 scripts/check_pin_drift.py` to report drift; it never rewrites the lock.
The ARTEX default branch moved several times on 2026-12-29; the table below records only
the latest re-observed snapshot (`8afbb505`), and the lock notes that earlier observations
were replaced. Re-verify claims before comparing against a newer commit.

| Reference | Repository | Pinned main/HEAD commit | Licence | Observed |
|---|---|---|---|---|
| Decepticon | https://github.com/BitterSecurity/Decepticon | `4a2fe170dc0569b2229fe95cee30b06531297c57` | Apache-2.0 | 2026-12-29T23:17:26Z |
| PentAGI | https://github.com/vxcontrol/pentagi | `bfe9bf15a5748c71d265cad6c1ef8eab293ce98b` | MIT + EULA | 2026-12-29T23:17:26Z |
| ARTEX | https://github.com/BaaRai/ARTEX | `8afbb505330a84359592dc36db253a7f0a88dfcf` | AGPL-3.0 | 2026-12-29T23:17:26Z (snapshot) |
| Strix | https://github.com/usestrix/strix | `0477eb6ddb73f99919953f5784063da18a910fef` | Apache-2.0 | 2026-12-29T23:17:26Z |

## What v1.0 is today (read before the matrix)

Three layers, kept separate. Do not read one as another:

**v2 supersession note:** this section and the matrix below are the v1.0 baseline
snapshot (2026-12-29). Waves 1-4 delivered the v2 status block above; where a row
still describes v1.0 absence (planner state, proof harnesses, MFA/SSE tickets,
AST rules, frozen local result, retention tooling, fuzz/coverage gates, local
chaos/scale drills), read the v2 status block and the recorded caps as current.

1. **Default deterministic scanner** (no LLM, runs today): signed RoE, deterministic
   admission gate, R0/R1 tools (`source.list`, `source.read`, `code.scan` with nine
   regex rules plus four `AEGIS-AST-*` AST rules in `aegis/tools.py` and
   `aegis/static_analysis.py`, passive `http.observe` with GET/HEAD), R2
   `http.active_probe` and sandbox terminal/Python sessions, R3 `proof.lab_demo` for
   one SHA-256-pinned lab fixture, finding lifecycle, reports, constrained remediation
   for four rules, and clean retest. Fixed four-role sequence in
   `aegis/runner.py:AGENT_ROLES`.
2. **Optional adapters** (present, not on the default scan path): LLM gateway and
   untrusted specialists (`plan --llm`, `triage --llm`; loopback-fake tested, no live
   provider tested here), advisory memory (`aegis/memory.py`, 64-dim hashed
   bag-of-words; optional pgvector), graph export and Neo4j sync (fake-tested),
   browser session (needs an external `BROWSER_DRIVER`; none shipped), Go/PostgreSQL
   control plane, React console, MCP adapters, signed data-only skills, OTLP export,
   Docker/Compose/Kubernetes manifests (structurally validated only).
3. **Roadmap, not built** (`docs/ROADMAP_V2.md`): autonomous LLM planner–worker loop,
   recording MITM proxy and shipped Playwright driver, persistent PTY/tmux sessions,
   real security tools (Nuclei, sqlmap, Semgrep, nmap), general dynamic proof, real
   semantic embeddings and active dual graph, native constant-time crypto,
   seccomp/container isolation, job fencing, port scope, public benchmarks and signed
   releases.

v1.0 does **not** run autonomous LLM attack loops, has **no shipping browser driver**,
**no MITM traffic recorder**, and **no general dynamic proof** beyond the pinned lab
fixture. It is not "production ready" and does not claim to be "better than all four"
references. The v2 definition of done and its honest boundary are in
`docs/ROADMAP_V2.md` section 3.

## Capability matrix

Status values: **adopted** (works and is tested in this repository), **partial** (core
rule implemented; parts remain limited or untested here), **adapter** (available with
a fake-tested or optional external integration), **deferred** (not built), **rejected**
(deliberately not planned for v1).

| # | Capability | v1.0 status | Concrete evidence (file, test, or documented absence) | Compared against (pinned) | Roadmap item |
|---|---|---|---|---|---|
| 1 | Canonical workflow: Engagement → Objective → Intent → Action | Partial | `aegis/models.py` (Engagement, Objective, Action), `aegis/runner.py:AGENT_ROLES` (fixed sequence); no persisted intent/frontier model — absence documented here | Decepticon `4a2fe170` OPPLAN; PentAGI `bfe9bf15` flow; ARTEX `8afbb505` exploration graph | V2-07, V2-08 |
| 2 | Authorization and scope: signed RoE + enforcement | Adopted | `aegis/roe.py`, `aegis/scope.py`, `aegis/policy.py`, `aegis/egress.py`, `aegis/broker.py`, `aegis/crypto.py`; tests under `tests/test_roe.py`, `test_policy.py`, `test_egress.py`, `test_scope.py`, `test_crypto.py` | Decepticon `4a2fe170` RoE; ARTEX `8afbb505` target gate and egress | V2-04 (port scope), V2-13 |
| 3 | Execution isolation and brokered tools | Partial | `aegis/sandbox.py` (Linux user/mount/PID/net/IPC/UTS namespaces, rlimits, fail-closed; library-only opt-in seccomp-bpf profile and rootless podman/gVisor runner, not enabled by shipped callers and not run here), `aegis/sessions.py`, `aegis/broker.py`; no AppArmor; R0/R1 run in-process; Docker adapter unverified | Decepticon `4a2fe170`; ARTEX `8afbb505` sandbox; Strix `0477eb6d` sessions | V2-04 |
| 4 | Knowledge and memory: graphs, evidence, pgvector | Adapter/partial | `aegis/store.py`, `aegis/evidence.py`, `aegis/coverage.py`, `aegis/pgstore.py`, `aegis/outbox.py`, `aegis/memory.py` (SQLite + optional pgvector; 64-dim hashed bag-of-words), `aegis/graph.py` (read-only export; Neo4j fake-tested), `migrations/0001_init.sql`; tests `test_memory.py`, `test_graph.py` | ARTEX `8afbb505` dual graph; PentAGI `bfe9bf15` pgvector memory | V2-07, V2-09 |
| 5 | Evidence and findings: hash-bound artifacts, proof levels, SARIF/JSON | Adopted | `aegis/evidence.py` (opt-in ChaCha20-Poly1305), `aegis/findings.py`, `aegis/report.py`, `aegis/baseline.py`; tests `test_evidence.py`, `test_findings.py`, `test_report_baseline.py`; general dynamic proof is lab-only (`aegis/tools_active.py:LAB_APP_SHA256`) | ARTEX `8afbb505` evidence; Strix `0477eb6d` outputs | V2-10, V2-11 |
| 6 | Agent supervision: fresh context, loop/stall detection, OPPLAN | Partial | `aegis/supervisor.py`, `aegis/agents.py` (deterministic, never call an LLM), `aegis/specialists.py` (CLI-only LLM helpers); no automatic multi-agent dispatch or Mentor/Reflector hook — absence documented here | PentAGI `bfe9bf15` Mentor/Reflector; Decepticon `4a2fe170` specialists | V2-08 |
| 7 | Model abstraction: tiers, failover, circuit breakers, budgets | Adapter | `aegis/gateway.py`, `aegis/providers.py` (OpenAI-compatible, Anthropic, Ollama), `aegis/specialists.py`; RoE `external_model_content` enforced; tested against loopback HTTP fakes only; unused by default scan | Decepticon `4a2fe170` model tiers; PentAGI `bfe9bf15` providers | V2-08, V2-09 |
| 8 | Interactive tooling: terminal, browser, proxy, Python sessions | Partial/gap | `aegis/sessions.py` (stateless one-shot `/bin/sh -c` and `python3 -I -S -c`), `aegis/tools_active.py`; `browser.session` returns `BROWSER_UNAVAILABLE` without external `BROWSER_DRIVER`; no MITM recorder and no Nuclei/sqlmap/Semgrep/nmap wrappers — absence documented here | Decepticon `4a2fe170` persistent terminals; ARTEX `8afbb505` :8788 proxy + browser; Strix `0477eb6d` Caido/Nuclei/Playwright | V2-10 |
| 9 | Operator experience: CLI, viewer, REST/SSE, GraphQL, React console | Adopted/partial | `aegis/cli.py`, `aegis/viewer.py`, `controlplane/` (REST/SSE/GraphQL, auth/RBAC), `console/`; console browser clicks only partial in this VM (see README); no published releases | Strix `0477eb6d` CLI/viewer; ARTEX `8afbb505` approvals UI; PentAGI `bfe9bf15` API | V2-06, V2-13 |
| 10 | Fix and verification: patch, tests, draft PR, clean retest | Partial | `aegis/remediation.py` (`SUPPORTED_RULES`: SECRET, DEBUG, TLS, XSS), `aegis/forge.py`, `aegis/retest.py`; generated regression tests check source lines; local and GitHub draft PRs fake-tested; `PatchSpecialist` not wired into remediation | Strix `0477eb6d` autofix; ARTEX `8afbb505` retester; Decepticon `4a2fe170` patcher | V2-11 |
| 11 | Scale and extensibility: PostgreSQL queue, signed packs, allowlisted MCP | Partial/adapter | `aegis/pgstore.py`, `migrations/` (`0001`, `0002` fence token/side effects/outbox receipts), `aegis/worker.py` (leases/reclaim, fence tokens, lost-lease stop), `aegis/outbox.py` (durable receipts), `aegis/skills.py`, `aegis/mcp.py`, `deploy/k8s/`; live PostgreSQL fencing and Docker/K8s unverified here | PentAGI `bfe9bf15` queue; Decepticon `4a2fe170` skills; Strix `0477eb6d` MCP | V2-03, V2-06, V2-14 |

## Deferred or unverified in v1.0 (explicit, not hidden)

- Live external services: real LLM provider keys, real GitHub repository draft PR, real
  Neo4j server, real browser driver, real OTLP backend, Docker image builds, Kubernetes
  cluster deployment. Code paths exist and are tested against loopback fakes or
  structurally. No live service was used here.
- Benchmark/evaluation corpus (`docs/EVALUATION.md`, V2-02), chaos/restart drills,
  backup/restore drills, staged rollout tiers, incident runbooks (brief Phases 10–11).
- LLM-driven planner–worker loop, Mentor/Reflector reasoning, memory-guided execution.
- Recording MITM proxy, shipped browser driver, persistent PTY/tmux sessions, and
  containerized Nuclei/sqlmap/Semgrep/nmap tooling.
- General dynamic proof beyond the pinned lab fixture; common-class proof plugins.
- Native constant-time crypto backend is optional/lazy (implementation exists; parity
  tests run in CI, not this VM), AppArmor/gVisor-or-VM default isolation and a separate
  egress sidecar; library-only opt-in seccomp/rootless runners are not enabled by shipped
  callers.
- Job fencing tokens and idempotent external side effects are implemented (V2-03); live
  PostgreSQL execution is CI-only and external API idempotency is not guaranteed end to end.
- External identity provider/MFA and multi-tenant control-plane hosting; port/protocol/method
  scope entries exist when present in the signed RoE.
- LLM-driven patch application: `PatchSpecialist` exists as a library helper, but only
  the constrained deterministic fixers are auto-applied and verified.
- General-purpose autofix beyond the four narrow rule classes.
- `browser.session` without a user-supplied driver.
- Packaged releases, SBOM/provenance artifacts, upgrade/rollback verification.

## Rejected for v1

- Autonomous internet-wide discovery and third-party targeting.
- Default post-exploitation, persistence, C2, credential dumping, evasion, or destructive
  testing; real-data exfiltration.
- Self-approval, self-merge, or self-deployment by agents.
- Treating model confidence or rule severity as verified proof.
- Dynamic proof against anything other than an authorized, explicitly approved fixture
  (v1: the pinned lab fixture only; v2 may add reversible authorized harnesses).

## Roadmap pointer

The merged, ordered plan that closed the v1.0/v2 gaps is `docs/ROADMAP_V2.md` (15
items, 4 phases); the current successor plan for the 2026-12-31 review gaps is
`docs/ROADMAP_V3.md`, with the expert loop in `docs/EXPERTS_V3.md`. The v1.0 rows
above remain the historical baseline snapshot with pinned upstream SHAs and repo
test/file evidence or explicit absence notes; the v2 status block records what
Waves 1-4 delivered and the caps that remain.
