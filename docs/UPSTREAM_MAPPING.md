# Upstream Mapping — patterns, pins, and v1.0 status

Date: 2026-12-29. Sources: the capability matrix in `roadmap-app/src/data.ts`, the
two attached v2 technical review reports dated 2026-12-29 (ZIPs
`cerebrus-technical-review-and-comparison*.zip`; external attachments, not part of this
repository), and the pinned upstream snapshots below. Full upstream trees were not
reviewed; the document paths used are listed in `docs/pinned-sources.lock`.

Cerebrus implements patterns from Decepticon, PentAGI, ARTEX and Strix. It is not a
drop-in replacement for any of them and does not bundle their runtimes. No upstream
code, prompt, or skill was copied; see `docs/PROVENANCE.md`.

## Pinned comparison baseline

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

1. **Default deterministic scanner** (no LLM, runs today): signed RoE, deterministic
   admission gate, R0/R1 tools (`source.list`, `source.read`, `code.scan` with nine
   line regexes in `aegis/tools.py`, passive `http.observe` with GET/HEAD), R2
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

The merged, ordered plan that closes these gaps is `docs/ROADMAP_V2.md` (15 items,
4 phases). The expert review loop is `docs/EXPERTS_V2.md`. Every row in the capability
matrix names its roadmap item so "status in v1.0" and "planned in v2" stay separate.
