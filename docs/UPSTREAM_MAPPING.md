# Upstream Mapping — patterns, pins, and v1.0 status

Date: 2026-12-29. Sources: the capability matrix in `roadmap-app/src/data.ts`, the
two attached v2 technical review reports dated 2026-12-29 (ZIPs
`cerebrus-technical-review-and-comparison*.zip`; external attachments, not part of this
repository), and the pinned upstream snapshots below. Full upstream trees were not
reviewed; the document paths used are listed in `docs/pinned-sources.lock`.

Cerebrus implements patterns from Decepticon, PentAGI, ARTEX and Strix. It is not a
drop-in replacement for any of them and does not bundle their runtimes. No upstream
code, prompt, or skill was copied; see `docs/PROVENANCE.md`.

## Current capability status (2027-01-01) — authoritative

This table is the single current capability ledger for README, `docs/EVALUATION.md`
and this file. Where the historical v1.0/v2 text below conflicts, this table wins.
Cerebrus is **not production ready**, **not comparable** to the four references and
**not better than all four**; no XBOW/OWASP/reference baseline run exists. The
ordered plan is `docs/ROADMAP_V4.md` with experts in `docs/EXPERTS_V4.md`.

| Capability | Current status (2027-01-01) | Evidence / caps |
|---|---|---|
| Default deterministic scanner | Implemented; no LLM on the default path. Fixed four-role sequence, 9 regex + 4 AST-class rules, passive HTTP GET/HEAD, R2 active probe/sandbox sessions, R3 pinned-lab proof. | `aegis/runner.py`, `aegis/tools.py`, `aegis/static_analysis.py`, `aegis/tools_active.py`; local suite 1203 tests OK (15 skipped) on fixed tree `0276f1c9`. The "autonomous engine" is a deterministic state machine with 0 LLM calls. |
| Optional LLM planner/specialists | Optional adapters only (`plan --llm`, `triage --llm`); untrusted helpers, not on the default scan path; loopback-fake tested. | `aegis/gateway.py`, `aegis/providers.py`, `aegis/specialists.py`, `aegis/planner.py`, `aegis/frontier.py`; no live provider verified here. V4-09 covers first-class gated planning. |
| Advisory memory / graph | SQLite or optional pgvector; default offline embedding is a hashed 64-dim bag-of-words fallback, not real semantic embeddings. Optional OpenAI/Ollama embeddings exist (fake-tested). Graph export/Neo4j sync fake-tested. | `aegis/memory.py`, `aegis/graph.py`; hashed fallback and mixed-version failures documented; live Neo4j/embedding providers unverified. |
| Proof and verification | `aegis-proof-v2` caps `xss_canary`/`reflected_canary`/`sql_canary` at `REPRODUCED` and `auth_diff` at `CORROBORATED`; all four are non-impact-capable. `idor_two_account` and `ssrf_callback` are loopback-only impact-capable oracles on the pinned lab fixture. A browser-execution impact oracle is missing. Under V4-02, static-only `verify` self-match is `CORROBORATED`/`RULE_RECONFIRMED` in `TRIAGE`, not `VALIDATED`/`REPRODUCED` or dynamic proof; only independent dynamic or taint evidence validates. | `aegis/proof_harnesses.py`, `aegis/findings.py`, `aegis/agents.py`; test fixtures loopback-only. |
| Runtime, native crypto, seccomp | Dev/test keeps pure-Python crypto fallback and opt-in seccomp. Production worker image sets `AEGIS_REQUIRE_NATIVE_CRYPTO=1` and `AEGIS_SANDBOX_MODE=production` (forces `aegis-seccomp-v1`, forbids insecure fallback) and pins `cryptography==51.0.1`; proxy image also pins it. R0/R1 parsing still runs in-process. Rootless Podman/gVisor helpers exist but are not wired/verified; AppArmor/SELinux and K8s seccomp enforcement are unverified; positive native/TLS paths were skipped in this VM. | `aegis/crypto.py`, `aegis/sandbox.py`, `aegis/tools.py`, `aegis/sessions.py`, `deploy/docker/{worker,proxy}.Dockerfile`, `deploy/k8s/**`; V4-03 covers parser isolation and container defaults. |
| Browser and traffic proxy | Loopback `RecordingProxy` supports `CONNECT` TLS MITM (default `mitm`; needs native `cryptography`, fails closed `MITM_CRYPTO_UNAVAILABLE`; `AEGIS_PROXY_CONNECT_MODE=refuse` disables). Positive TLS handshake is unverified locally; proxy/browser containers are draft/unbuilt locally. `browser.session` needs an external `BROWSER_DRIVER` or returns `BROWSER_UNAVAILABLE`; browser handoff digests and operator takeover records exist, but no replay bundles (`repro.py`/`repro.sh`), no AuthMatrix/header swapping, no WebSocket/download/upload capture and no verified live view. No PTY/tmux daemon (persistent cwd/allowlisted env only). | `aegis/proxy.py`, `aegis/sessions.py`, `deploy/docker/{proxy,browser}/**`, `tests/test_{proxy,browser,sessions}.py`; V4-06/V4-08 cover replay, browser E2E, auth matrix and PTY. |
| Pinned tools and parsers | Nuclei, sqlmap, Semgrep and nmap have strict argv/pinned-version wrappers and versioned fail-closed parsers (`aegis-tool-parser-v1`) with fixtures; stdlib Python taint rules are in default code audit. Real binaries/tool images are metadata-only/unrun locally; Semgrep default argv uses unpinned registry config `p/security-audit`; the local taint rule pack `deploy/docker/tools/semgrep-rules/taint-rules.yml` is unwired/unexecuted (no digest). | `aegis/tool_manifests.py`, `aegis/tool_parsers.py`, `aegis/taint_analysis.py`, `deploy/docker/tools/**`, `tests/test_{tool_manifests,tool_parsers,static_analysis}.py`; V4-07/V4-11 cover tool images, pinned Semgrep rules and polyglot SAST. |
| Control plane, identity, operations | Go REST/SSE/GraphQL control plane, PostgreSQL store/outbox, job fencing, RBAC/TOTP MFA, React console; SSE tickets and MFA challenges are single-replica in-memory state. No OIDC/SAML/SCIM; retention/key-rotation scripts and runbooks exist; live PostgreSQL/Docker/Kind/Playwright are CI-verified as recorded below, live provider/GitHub/Neo4j and non-CI host drills are unverified. | `controlplane/**`, `migrations/**`, `aegis/pgstore.py`, `docs/OPERATIONS.md`; Python `PostgresStore` applies sorted versioned migrations `0001`..`0004` and the explicit `0005` audit guard, with a fresh-DB idempotent rerun test (G1 closed; CI run `53207588696`, PostgreSQL job `164768781223`, 101 tests OK). |
| Verification, evaluation, release | Current V4 CI evidence: head `d7aaec57`, CI run [53209291255](https://github.com/knarayanareddy/Cerebrus/actions/runs/53209291255) (12 jobs) and Security run [53209291302](https://github.com/knarayanareddy/Cerebrus/actions/runs/53209291302) (4 jobs) passed and published artifacts listed below. Historical Wave 2 snapshot: tree `ae8faad1` at head `1f3d3b64`, CI `53143927342` and Security `53143927358` passed. Only a frozen local smoke result exists (blind 2 passed/1 unsupported; hinted 1 passed); no XBOW/OWASP/reference baseline run, no tagged release and release workflow has no runs. | `docs/EVALUATION.md`, `releases/benchmarks/`, `.github/workflows/**`, `docs/RELEASE.md`, `docs/reviews/v4-wave-2-acceptance-gaps.md`; V4-04/V4-05/V4-13 cover live evidence and comparative benchmark. |

### V4 live CI evidence and artifact ledger (2027-01-01)

Head `d7aaec57`. CI run `53209291255` passed all 12 jobs; Security run
`53209291302` passed all 4 jobs. Artifacts have 7-day retention and expire
2027-01-08. Local VM PostgreSQL/Docker/Compose/Kind execution remains
unverified locally; these results are from GitHub Actions only.

| Capability check | Run / job | Artifact | Artifact link |
|---|---|---|---|
| PostgreSQL tests | CI `53209291255` / job `164774165145` | `postgres-tests` (`18429357016`, 408 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429357016> |
| Compose smoke | CI `53209291255` / job `164774165175` | `compose-smoke` (`18429730738`, 215 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429730738> |
| Kind smoke | CI `53209291255` / job `164774165225` | `kind-smoke` (`18428849928`, 285 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428849928> |
| Docker images | CI `53209291255` / job `164774165201` | `docker-images` (`18428853267`, 5007 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428853267> |
| Secret scan | Security `53209291302` / job `164774165410` | `security-secret-scan` (`18428424339`, 400 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428424339> |
| Dependency scan | Security `53209291302` / job `164774165816` | `security-dependency-scan` (`18429124345`, 525 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429124345> |
| Container image scan | Security `53209291302` / job `164774165852` | `security-image-scan` (`18429601543`, 5208 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429601543> |
| Long fuzz | Security `53209291302` / job `164774165653` | `security-fuzz-long` (`18428114461`, 1555 B) | <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428114461> |

**Open maintainer-only manual action:** update the GitHub repository description from
the stale `Autonomous Hacking Agent for Red Team` to accurate wording (for example
`Evidence-first authorized assessment platform (AEGIS)`). Verify with
`gh api repos/knarayanareddy/Cerebrus --jq .description`. Agents must not change
repository settings without maintainer authorization.

## v2 status (2026-12-31) — historical, read with the current table above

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
harnesses delivered. At Wave 3 it was a forward proxy only; V3 Wave 2 added partial
`CONNECT` TLS MITM (see current table above). Still no PTY/tmux daemon, verified
operator browser take-over/live view or replay/AuthMatrix capture; in-band canary
only at Wave 3; memory benchmark not run. PostgreSQL/Docker/Playwright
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

## What v1.0 was (historical baseline; see current status above)

Three layers, kept separate. Do not read one as another:

**Supersession note:** this section and the matrix below are the v1.0 baseline
snapshot (2026-12-29). Waves 1–4 and V3 Wave 1/2 added later work; where a row
still describes a v1.0 absence or old cap, the current capability status table
at the top of this file is authoritative.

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
3. **Roadmap, not built at v1.0 baseline** (`docs/ROADMAP_V2.md`): autonomous LLM
   planner–worker loop, recording MITM proxy and shipped Playwright driver,
   persistent PTY/tmux sessions, real security tools (Nuclei, sqlmap, Semgrep,
   nmap), general dynamic proof, real semantic embeddings and active dual graph,
   native constant-time crypto, seccomp/container isolation, job fencing, port
   scope, public benchmarks and signed releases. Current status (2027-01-01):
   wrappers/parsers, partial loopback `CONNECT` TLS MITM, production crypto/seccomp
   modes and deterministic fencing exist; real tool binaries/images, browser
   driver container, PTY/tmux, replay/AuthMatrix, parser isolation, rootless/gVisor
   enforcement and comparative benchmarks remain open or unverified.

v1.0 did **not** run autonomous LLM attack loops, had **no shipping browser driver**,
**no MITM traffic recorder**, and **no general dynamic proof** beyond the pinned lab
fixture. Cerebrus is still not "production ready" and does not claim to be
"comparable" or "better than all four" references. Current capability status is
summarized in the table above; the v2 definition of done and its honest boundary
are in `docs/ROADMAP_V2.md` section 3 and `docs/ROADMAP_V4.md`.

## Capability matrix

Status values: **adopted** (works and is tested in this repository), **partial** (core
rule implemented; parts remain limited or untested here), **adapter** (available with
a fake-tested or optional external integration), **deferred** (not built), **rejected**
(deliberately not planned for v1).

| # | Capability | v1.0 status | Concrete evidence (file, test, or documented absence) | Compared against (pinned) | Roadmap item |
|---|---|---|---|---|---|
| 1 | Canonical workflow: Engagement → Objective → Intent → Action | Partial | `aegis/models.py` (Engagement, Objective, Action), `aegis/runner.py:AGENT_ROLES` (fixed sequence); no persisted intent/frontier model — absence documented here | Decepticon `4a2fe170` OPPLAN; PentAGI `bfe9bf15` flow; ARTEX `8afbb505` exploration graph | V2-07, V2-08 |
| 2 | Authorization and scope: signed RoE + enforcement | Adopted | `aegis/roe.py`, `aegis/scope.py`, `aegis/policy.py`, `aegis/egress.py`, `aegis/broker.py`, `aegis/crypto.py`; tests under `tests/test_roe.py`, `test_policy.py`, `test_egress.py`, `test_scope.py`, `test_crypto.py` | Decepticon `4a2fe170` RoE; ARTEX `8afbb505` target gate and egress | V2-04 (port scope), V2-13 |
| 3 | Execution isolation and brokered tools | Partial | `aegis/sandbox.py` (Linux user/mount/PID/net/IPC/UTS namespaces, rlimits, fail-closed; seccomp profile forced by `AEGIS_SANDBOX_MODE=production` in the V3 Wave 2 worker image, opt-in in dev/test; library-only rootless podman/gVisor runner not wired/verified here), `aegis/sessions.py`, `aegis/broker.py`; no AppArmor/SELinux; R0/R1 run in-process; Docker adapter unverified locally | Decepticon `4a2fe170`; ARTEX `8afbb505` sandbox; Strix `0477eb6d` sessions | V2-04, V4-03 |
| 4 | Knowledge and memory: graphs, evidence, pgvector | Adapter/partial | `aegis/store.py`, `aegis/evidence.py`, `aegis/coverage.py`, `aegis/pgstore.py`, `aegis/outbox.py`, `aegis/memory.py` (SQLite + optional pgvector; default offline embedding is a 64-dim hashed bag-of-words fallback, not real semantic embeddings; optional providers fake-tested), `aegis/graph.py` (read-only export; Neo4j fake-tested), `migrations/0001_init.sql`; tests `test_memory.py`, `test_graph.py` | ARTEX `8afbb505` dual graph; PentAGI `bfe9bf15` pgvector memory | V2-07, V2-09, V4-09 |
| 5 | Evidence and findings: hash-bound artifacts, proof levels, SARIF/JSON | Adopted | `aegis/evidence.py` (opt-in ChaCha20-Poly1305), `aegis/findings.py`, `aegis/report.py`, `aegis/baseline.py`; tests `test_evidence.py`, `test_findings.py`, `test_report_baseline.py`; general dynamic proof is lab-only (`aegis/tools_active.py:LAB_APP_SHA256`) | ARTEX `8afbb505` evidence; Strix `0477eb6d` outputs | V2-10, V2-11 |
| 6 | Agent supervision: fresh context, loop/stall detection, OPPLAN | Partial | `aegis/supervisor.py`, `aegis/agents.py` (deterministic, never call an LLM), `aegis/specialists.py` (CLI-only LLM helpers); no automatic multi-agent dispatch or Mentor/Reflector hook — absence documented here | PentAGI `bfe9bf15` Mentor/Reflector; Decepticon `4a2fe170` specialists | V2-08 |
| 7 | Model abstraction: tiers, failover, circuit breakers, budgets | Adapter | `aegis/gateway.py`, `aegis/providers.py` (OpenAI-compatible, Anthropic, Ollama), `aegis/specialists.py`; RoE `external_model_content` enforced; tested against loopback HTTP fakes only; unused by default scan | Decepticon `4a2fe170` model tiers; PentAGI `bfe9bf15` providers | V2-08, V2-09 |
| 8 | Interactive tooling: terminal, browser, proxy, Python sessions | Partial/gap | `aegis/sessions.py` (one-shot commands with persisted redacted cwd/env; no PTY/tmux daemon), `aegis/tools_active.py`; `browser.session` returns `BROWSER_UNAVAILABLE` without external `BROWSER_DRIVER`; `aegis/proxy.py` has partial loopback `CONNECT` TLS MITM (needs native `cryptography`; positive handshake unverified locally; `AEGIS_PROXY_CONNECT_MODE=refuse` disables); draft proxy/browser containers unbuilt locally; Nuclei/sqlmap/Semgrep/nmap strict wrappers and fail-closed parsers exist, but real binaries/tool images are not run/verified, Semgrep default config is unpinned and the local taint pack is unwired | Decepticon `4a2fe170` persistent terminals; ARTEX `8afbb505` :8788 proxy + browser; Strix `0477eb6d` Caido/Nuclei/Playwright | V2-10, V4-06, V4-07, V4-08 |
| 9 | Operator experience: CLI, viewer, REST/SSE, GraphQL, React console | Adopted/partial | `aegis/cli.py`, `aegis/viewer.py`, `controlplane/` (REST/SSE/GraphQL, auth/RBAC), `console/`; console browser clicks only partial in this VM (see README); no published releases | Strix `0477eb6d` CLI/viewer; ARTEX `8afbb505` approvals UI; PentAGI `bfe9bf15` API | V2-06, V2-13 |
| 10 | Fix and verification: patch, tests, draft PR, clean retest | Partial | `aegis/remediation.py` (`SUPPORTED_RULES`: SECRET, DEBUG, TLS, XSS), `aegis/forge.py`, `aegis/retest.py`; generated regression tests check source lines; local and GitHub draft PRs fake-tested; `PatchSpecialist` not wired into remediation | Strix `0477eb6d` autofix; ARTEX `8afbb505` retester; Decepticon `4a2fe170` patcher | V2-11 |
| 11 | Scale and extensibility: PostgreSQL queue, signed packs, allowlisted MCP | Partial/adapter | `aegis/pgstore.py` (currently applies migrations 0001, 0002 and 0005 only; 0003/0004 drift is a known V4-04 gap), `migrations/` (`0001`..`0005`; Go control plane applies all sorted files), `aegis/worker.py` (leases/reclaim, fence tokens, lost-lease stop), `aegis/outbox.py` (durable receipts), `aegis/skills.py`, `aegis/mcp.py`, `deploy/k8s/`; live PostgreSQL fencing and Docker/K8s unverified locally (CI-verified where recorded) | PentAGI `bfe9bf15` queue; Decepticon `4a2fe170` skills; Strix `0477eb6d` MCP | V2-03, V2-06, V2-14, V4-04, V4-10 |

## Deferred or unverified in the v1.0 baseline (historical; see current status above)

- Live external services: real LLM provider keys, real GitHub repository draft PR, real
  Neo4j server, real browser driver, real OTLP backend, Docker image builds, Kubernetes
  cluster deployment. Code paths exist and are tested against loopback fakes or
  structurally. No live service was used here.
- Benchmark/evaluation corpus (`docs/EVALUATION.md`, V2-02), chaos/restart drills,
  backup/restore drills, staged rollout tiers, incident runbooks (brief Phases 10–11).
- LLM-driven planner–worker loop, Mentor/Reflector reasoning, memory-guided execution.
- At v1.0: recording MITM proxy, shipped browser driver, persistent PTY/tmux sessions
  and containerized Nuclei/sqlmap/Semgrep/nmap tooling. Current status: partial
  loopback `CONNECT` TLS MITM exists (positive TLS handshake and replay/AuthMatrix
  capture unverified); browser driver container is draft/unverified; persistent
  shell state exists but no PTY/tmux daemon; tool wrappers/parsers exist but real
  binaries/tool images are unrun.
- General dynamic proof beyond the pinned lab fixture; common-class proof plugins.
- Native constant-time crypto backend is optional/lazy in dev/test (production worker
  mode `AEGIS_REQUIRE_NATIVE_CRYPTO=1` fails closed without it; parity tests run in CI,
  not this VM). Seccomp is forced by `AEGIS_SANDBOX_MODE=production` (worker image) and
  opt-in otherwise; R0/R1 parsing stays in-process; rootless podman/gVisor helpers are
  not wired/verified; AppArmor/SELinux and a separate egress sidecar are absent.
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
items, 4 phases); `docs/ROADMAP_V3.md` (with `docs/EXPERTS_V3.md`) tracks the
2026-12-31 gaps, and the current successor plan for the 2027-01-01 review ZIPs is
`docs/ROADMAP_V4.md` with the expert loop in `docs/EXPERTS_V4.md`. The v1.0 rows
above remain the historical baseline snapshot with pinned upstream SHAs and repo
test/file evidence or explicit absence notes; the v2 status block records what
Waves 1-4 delivered and the caps that remain.
