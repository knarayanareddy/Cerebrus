# Cerebrus — AEGIS Production Roadmap V4 (merged from the 2027-01-01 review ZIPs)

Date: 2027-01-01. Base reviewed: pushed branch head
`bfa15d9fc38010e0376fd98864a9f1c64927a22b` (`freebuff/production-roadmap`, tree
`3ede3e89`; verified Wave 2 code snapshot tree `ae8faad1` at head `1f3d3b64`).
Status: successor plan to `docs/ROADMAP_V3.md`. This file merges the three
external review dashboards, removes duplicate items, resolves their ordering
conflict, and maps every item to current files and acceptance checks.

Inputs (external attachments in this workspace, not committed to the repo):

- **Review A** — `cerebrus-comparative-technical-review (1).zip`
  (`src/data/reviewData.ts`): comparative review of Cerebrus vs Decepticon,
  PentAGI, ARTEX and Strix. Strengths `STR-01`..`STR-03`; findings `DEF-01`..
  `DEF-07`; roadmap `IMP-01`..`IMP-07`. Static source and docs review of the
  Wave 4 snapshot (`b0c8565` / earlier `main`); no targets or reference repos
  were executed.
- **Review B** — `cerebrus-comparative-technical-review.zip` (`src/App.tsx`):
  end-to-end review with claim checks, local test run (1,082 Python tests,
  11 skipped), console build, lab scan and evidence verify. Issues: static
  `REPRODUCED` self-match (High), no payload-based dynamic validation on the
  default path (High), weak isolation for untrusted parsing (High), pure-Python
  crypto default (Medium), naming overstates capability (Medium), no
  comparative evidence (Medium), docs heavy/self-attested (Low); improvements
  1–6.
- **Review C** — `cerebrus-security-tool-comparison.zip` (`src/App.tsx`):
  technical review and scorecard against the same four references. Risks (High:
  hand-rolled crypto default, weak isolation, shallow default detection,
  headline autonomy not on default path; Medium: unverified integration,
  self-certifying docs, no comparative benchmark; Low: documentation drift) and
  a four-phase roadmap (truth layer; security foundations; capability gap;
  prove and package).

The three reviews describe an earlier snapshot than current branch head. V3
Wave 1/2 work already added parts of the requested fixes (production crypto and
sandbox modes, `CONNECT` TLS MITM in `aegis/proxy.py`, proof-level caps, pinned
tool parsers, loopback-only IDOR/SSRF proof harnesses). This roadmap preserves
that work and lists what is still required; it does not treat a partial slice
as complete.

## 1. Shared verdict and honest boundary

All three reviews agree that the trust spine is strong: fail-closed policy and
canonical action hashes (`STR-01`), signed/hash-bound evidence and honest
truncation exit codes (`STR-02`), job fencing and durable side effects
(`STR-03`), signed RoE, single-use approvals and independent verification
semantics. Review B/C also record honest limits and real test discipline.

All three agree that Cerebrus is **not production ready** and **not comparable
yet**: no XBOW, OWASP or reference baseline run exists; browser/traffic/tooling
depth and default-path dynamic validation lag the four references; isolation
and native-crypto defaults are incomplete; control-plane state is single-replica;
packaging, console flows and live integration evidence are incomplete.

"Better than all four reference repos" is not a feature-name or marketing
claim. It means signed, reproducible comparative results on the authorized
assessment scope in `docs/PRODUCT_CHARTER.md`, with the trust invariants in
`AGENTS.md` preserved. `AGENTS.md` rules 1, 3, 4, 5, 6, 7, 10 and 11 remain
binding: local labs/loopback only, policy before tools, fail closed, no secrets,
trusted identity, stdlib core, draft PRs only, honest claims. No C2,
persistence, lateral movement, credential dumping, evasion or destructive
testing is added.

## 2. Ordering conflict and resolution

The reviews conflict on execution order:

- **Review A** puts database/CI verification and browser/tool containers in P0
  (`IMP-01`, `IMP-02`), and puts LLM autonomy and protocol verifiers before
  proof-semantics/dynamic-validation cleanup. Review B's High findings on
  static self-verification and untrusted code isolation are not P0 in Review A.
- **Review B** puts truth in verification first (dynamic oracles and second
  evidence before `VALIDATED`), then sandbox hardening and native crypto,
  then browser/tools and gated LLM planning, then the head-to-head benchmark.
- **Review C** puts the truth layer first (repo description, one capability
  matrix, docs cleanup), then security foundations, then capability gap, then
  prove/package and benchmark.

**Resolution — truth and foundations first, benchmark last:**

1. **Truth before features (V4-01, V4-02).** Review B's proof finding and
   Review C's truth layer come first. A system that labels a regex self-match
   as `REPRODUCED` or a docs claim as production-ready cannot publish valid
   comparative results.
2. **Security foundations before capability (V4-03).** Native crypto, Linux
   sandbox/seccomp defaults and isolated parsing of untrusted input come before
   browser, tool and LLM work, matching Review B/C. Review A's `IMP-01` third
   step (seccomp/crypto) is merged here; its migration/CI part is V4-04.
3. **Data and live verification next (V4-04, V4-05).** Review A's migration drift
   and live-stack CI gap are real P0 defects, but they are scheduled right after
   the proof/truth contract so the live runs verify the correct semantics.
4. **Capability gap after the gate (V4-06..V4-11).** Browser/traffic MITM and
   replay, pinned tools, persistent sessions/OOB proof classes, gated LLM
   planner with protocol verifiers, control-plane HA/SSO and polyglot
   SAST/remediation. Every action still crosses `ActionBroker`,
   `policy.evaluate_action`, RoE and approvals.
5. **Package and prove last (V4-12, V4-13).** Release/console/CI packaging
   precedes the comparative benchmark; the benchmark is last because it
   depends on all capability, proof and runtime items. Review A's `IMP-06`,
   Review B's improvement 5 and Review C's Phase 4 benchmark are merged in
   V4-13. No "comparable" or "better than reference" claim is allowed before
   V4-13 evidence is signed, frozen and reproducible.

## 3. Merged roadmap (ordered)

Priorities: **P0** = required before any production-readiness claim; **P1** =
required for reference-grade capability; **P2** = required for sustained
operations and external proof. Order is execution order.

### Phase 0 — Truth, proof semantics and security foundations

#### V4-01 — Truthful claims, one capability status and a scannable README

- **Sources:** B issue "Documentation is heavy and self-attested" + improvement
  6; C risk "Self-certifying documentation", risk "Documentation drift", Phase 1;
  A `DEF-04` labeling part.
- **Priority:** P0.
- **Current state:** `README.md` is very long and mixes Wave history with current
  claims; `docs/UPSTREAM_MAPPING.md`, `docs/EVALUATION.md`, `docs/RELEASE.md`
  and `README.md` have overlapping status rows; the GitHub repo description is
  still the stale "Autonomous Hacking Agent for Red Team" (human maintainer
  action, not done by agents). V3 already keeps a capability matrix and honest
  caps.
- **Required work:**
  1. Keep one authoritative capability/status table and link to it from README;
     move long wave/critic logs behind links. State deterministic default,
     optional LLM planner, and explicit unverified/capped labels.
  2. Reconcile tool rows (Nuclei/sqlmap/Semgrep/nmap) so each tool has one
     status across README, `UPSTREAM_MAPPING.md` and `EVALUATION.md`; remove
     stale "not built" claims where wrappers/parsers exist, and keep "not run"
     labels where true.
  3. Rename or clearly label "autonomous" and "semantic memory" where the
     default path is deterministic and the fallback embedding is hashed; do not
     claim model reasoning that is not implemented.
  4. Record the maintainer-only repo-description change as an open manual
     action with a verification command.
- **Files:** `README.md`, `docs/UPSTREAM_MAPPING.md`, `docs/EVALUATION.md`,
  `docs/RELEASE.md`, `docs/OPERATIONS.md`, `docs/ROADMAP_V4.md`,
  `docs/EXPERTS_V4.md`, `tests/test_release_artifacts.py`.
- **Acceptance checks:**
  - README starts with a short quickstart, current capability matrix link and
    honest boundary; wave/critic logs are not required reading.
  - Every tool/capability row has one status and one evidence link; no stale
    contradiction remains between README and `UPSTREAM_MAPPING.md`.
  - No doc claims production ready, parity or "better than all four" before
    V4-13 passes; no "autonomous/semantic" wording overstates default behavior.
  - Repo-description manual action stays marked open until a maintainer changes
    it; `python3 -m unittest tests.test_release_artifacts` passes.

#### V4-02 — Make verification semantics true: static reconfirmation is not dynamic proof

- **Sources:** B High "'REPRODUCED' is a self-match, not proof" + High "No
  payload-based dynamic validation on the default path" + improvement 1; C risk
  "Shallow detection on the default path"; A `STR-02` invariant.
- **Priority:** P0.
- **Current state:** `aegis/agents.py` `VerifierAgent` re-runs the same
  `code.scan` rule and the same sink fingerprint, then sets `VALIDATED` with
  proof `REPRODUCED`. `aegis/proof_harnesses.py` has versioned
  `aegis-proof-v2` contracts; `xss_canary`/`reflected_canary`/`sql_canary`/
  `json_body_canary` cap at `REPRODUCED` and are `impact_capable=False`;
  `auth_diff` caps at `CORROBORATED`; loopback-only `idor_two_account` and
  `ssrf_callback` are impact-capable on the pinned lab. Default `http.observe`
  remains passive GET/HEAD; no payload-based SQLi/XSS/SSRF/IDOR validation on
  the default path.
- **Required work:**
  1. Separate static reconfirmation from dynamic reproduction. Add an explicit
     lower label/state for a second static match (for example
     `RULE_RECONFIRMED`/`CORROBORATED`), and require new evidence from a
     different action and proof at least `REPRODUCED` before `VALIDATED` under
     `AGENTS.md` rule 4. Do not weaken trusted checks; update lifecycle tests
     and record the contract change in `docs/ARCHITECTURE_V1.md`/addendum if
     trust semantics change.
  2. Add per-class dynamic validators for XSS, SQLi (boolean/time differentials),
     SSRF (out-of-band callback) and IDOR (two identities) on the authorized
     lab/loopback path; gate by RoE risk and approval. Keep tests loopback-only.
  3. Make parser/static findings enter as observations or draft findings until
     an independent signal exists; preserve redaction and evidence-first flow.
- **Files:** `aegis/agents.py`, `aegis/findings.py`, `aegis/proof.py`,
  `aegis/proof_harnesses.py`, `aegis/runner.py`, `aegis/report.py`,
  `aegis/tools_active.py`, `tests/test_agents.py`, `tests/test_findings.py`,
  `tests/test_proof*.py`, `tests/test_runner*.py`.
- **Acceptance checks:**
  - Re-running the same static rule on the same file cannot produce `VALIDATED`
    or proof `REPRODUCED`; static-only findings carry the lower label and tests
    prove it.
  - Each dynamic validator has positive, negative and clean fixtures; payload
    actions stay behind `ActionBroker`, policy, scope and approvals; no test
    contacts a non-loopback host.
  - `record_proof` still rejects overstated/tampered payloads and requires two
    distinct proof actions and actors; full Python suite passes.

#### V4-03 — Native crypto, sandbox/seccomp defaults and isolated untrusted parsing

- **Sources:** A `DEF-03`, `DEF-05`, `IMP-01` (crypto/seccomp step), `IMP-07`
  (R0/R1 sandbox step); B High "Weak isolation for the untrusted code path" +
  Medium "Trust anchors use pure-Python crypto by default" + improvements 3–4;
  C High "Hand-rolled crypto on the default path" + High "Weak isolation for
  tool execution" + Phase 2.
- **Priority:** P0.
- **Current state (2027-01-01, CI evidence recorded):** `AEGIS_REQUIRE_NATIVE_CRYPTO=1` and
  `AEGIS_SANDBOX_MODE=production` are fail-closed in the production worker image
  and K8s config; `aegis-seccomp-v1` is default-on in production and
  `aegis/crypto.py` keeps pure-Python only for explicit dev/test. R0/R1
  `code.scan` and remediation parsing run in a bounded sandbox child.
  `AEGIS_SANDBOX_BACKEND=unshare|rootless-podman|rootless-gvisor` plus
  `AEGIS_SANDBOX_IMAGE` dispatches all `run_sandboxed` callers through the
  selected backend; missing runtime/image/seccomp or a failed startup probe
  fails closed. Real Linux unshare+seccomp adversarial tests run locally and
  in CI job `sandbox-adversarial`; container backends receive an explicit OCI
  `aegis-seccomp-v1` profile (blocked escape syscalls and denied clone
  namespace flags). Rootless Podman uses cgroup aggregate limits; gVisor adds
  `--runtime-flag ignore-cgroups` (rootless cgroups unavailable in CI) with a
  guest wrapper capping processes at <=4 and splitting `max_memory_mb` across
  per-process RLIMIT_AS (sum <= `max_memory_mb`) plus per-process
  RLIMIT_CPU/NPROC/FSIZE and the external wall-clock timeout (Sentry host
  overhead is outside guest rlimits). CI run `53204128134` on code head
  `3cf0b041` (remote `cbe1b8d4`) passed all 12 jobs, including
  `sandbox-adversarial` (preflight 64 tests OK, 2 skipped; real rootless Podman
  check 1 test OK, 20.354s; real gVisor check 1 test OK, 12.404s; both include
  fork/process-cap checks) and Compose/Kind/image jobs; earlier run `53199565577`
  on `aa3e2e96` passed the same checks before the fork tests (Podman 18.775s,
  gVisor 9.625s). Host AppArmor/SELinux is an explicit documented scope
  decision with owner and CI gate in `deploy/security/README.md`. Rootless
  Podman/gVisor/Docker/K8s execution was not run in this VM; live container
  evidence is CI-only. V4-03 CI evidence gate is met; round-5 Security,
  Assurance and Product critics ran on `f9952df7` and all High/Medium findings
  are fixed in `3cf0b041`, recorded in
  `docs/reviews/v4-wave-1-round-5-fixes.md`.
- **Required work:**
  1. Make production/release paths hard-fail without native `cryptography`
     (worker, control-plane-adjacent jobs, CLI release profile) and keep pure
     Python only for explicit dev/test with a visible label; add a startup /
     release check.
  2. Wire seccomp on by default for Linux R2/R3 callers and enable the rootless
     Podman/gVisor/container runner path when available; fail closed when
     unavailable. Keep explicit local-only insecure mode off remote selection.
  3. Move R0/R1 source parsing and `ast.parse`/regex scanning of untrusted repos
     into a read-only, no-network OS sandbox worker; a parser crash or resource
     exhaustion must not take down the worker.
  4. Add adversarial tests for blocked syscalls, escape attempts, secret reads,
     DNS rebinding, fork/memory/disk exhaustion and parser crash isolation; run
     them on Linux CI.
- **Files:** `aegis/crypto.py`, `aegis/sandbox.py`, `aegis/tools.py`,
  `aegis/runner.py`, `aegis/agents.py`, `aegis/worker.py`, `aegis/cli.py`,
  `aegis/tools_active.py`, `aegis/sessions.py`,
  `deploy/docker/{worker,controlplane}.Dockerfile`, `deploy/k8s/**`,
  `.github/workflows/ci.yml`, `deploy/security/README.md`,
  `tests/test_crypto*.py`, `tests/test_sandbox.py`,
  `tests/test_sandbox_adversarial.py`.
- **Acceptance checks:**
  - Production images contain pinned native crypto and refuse pure-Python
    signing/AEAD; release check fails when the backend is missing.
  - Linux CI exercises seccomp and rootless/container fail-closed behavior;
    adversarial tests prove blocked syscalls and cleanup.
  - A parser crash or resource-exhaustion input cannot terminate the worker
    process; no untrusted R0/R1 parsing runs in the trusted process.
  - No silently insecure fallback remains in shipped Linux callers.

### Phase 1 — Data integrity and live verification

#### V4-04 — Sync Python Postgres migrations and prove the live stack in CI

- **Sources:** A `DEF-01` (High), `DEF-04` (High), `IMP-01`; B check/issue
  "unverified integration" + improvement 6; C Phase 4 CI requirement.
- **Priority:** P0.
- **Current state (2027-01-01):** `aegis/pgstore.py` discovers sorted
  versioned migrations `0001`..`0004`, applies them in one transaction under an
  advisory lock, and then applies the explicit idempotent
  `0005_audit_gaps_append_only.sql` guard; missing directories and unknown
  unversioned numeric migrations fail closed. Go applies sorted `*.sql` files
  from the migration path. A fresh-database test in `tests/test_pgstore.py`
  covers versions `0001`..`0004`, all `0003` tables, all MFA columns, the
  audit-gap trigger and an idempotent second `PostgresStore` rerun on the same
  fresh database. CI run `53207588696` passed the PostgreSQL job (`101 tests`,
  `OK`) on head `bfb17f02` after the G1 extension. CI run `53209291255` on head
  `d7aaec57` passed all 12 `ci.yml` jobs and published `postgres-tests`,
  `compose-smoke`, `kind-smoke` and `docker-images`; Security run `53209291302`
  passed all 4 jobs and published four `security-*` artifacts. Earlier CI run
  `53204128134` passed all 12 jobs on code head `3cf0b041`; local VM
  PostgreSQL/Docker/Compose/Kind tests remain skipped/unverified. **V4-04
  remains open.** G1 and G2 are closed; remaining gaps in
  `docs/reviews/v4-wave-2-acceptance-gaps.md` are smoke scripts still pinning
  `0001_init.sql` (G3), Python/Go migration parity assertion (G4), and V4-05
  ledger/artifact links (G5).
- **Required work:**
  1. Replace the hardcoded Python migration tuple with sorted discovery of all
     `migrations/*.sql` files (same order as Go), recording applied versions in
     `schema_migrations`; ensure idempotent re-run and rollback/failure behavior.
  2. Add a fresh-PostgreSQL test that applies every migration from scratch via
     the Python worker path and checks planner, identity and audit-gap objects.
  3. Run and publish the full CI matrix (PostgreSQL, Compose, Kind, Playwright,
     security) on the implementation head; label anything not run as unverified.
  4. Include Docker/Compose/Kind/Playwright artifacts in CI evidence docs and
     keep local-VM caps explicit.
- **Files:** `aegis/pgstore.py`, `migrations/**`, `.github/workflows/ci.yml`,
  `.github/workflows/security.yml`, `scripts/{pg_smoke,compose_smoke,kind_smoke,full_stack_smoke}.py`,
  `docs/OPERATIONS.md`, `docs/PROVENANCE.md`, `README.md`,
  `tests/test_pgstore.py`, `tests/test_outbox.py`, `tests/test_memory.py`.
- **Acceptance checks:**
  - On a fresh database, Python `PostgresStore` applies all sorted migrations
    `0001`..`0005`; a schema check proves 0003 planner and 0004 identity tables
    exist; re-running is idempotent.
  - Live PostgreSQL tests pass under `.tools/venv/bin/python`/CI; Compose, Kind
    and Playwright jobs pass on the head with recorded run IDs and artifacts.
  - No doc claims a live check passed unless a run or artifact exists.

#### V4-05 — Live verification baseline and capability evidence ledger

- **Sources:** A `DEF-04`, `IMP-01`; B checks/unverified issue; C Phase 4
  ("Make Docker, PostgreSQL, Playwright and live-adapter CI jobs required and
  publish their artifacts").
- **Priority:** P0.
- **Current state:** `.github/workflows/live-adapters.yml` is opt-in and records
  explicit skips without secrets; `docs/EVALUATION.md`, `RELEASE.md`,
  `PROVENANCE.md` and `UPSTREAM_MAPPING.md` mix historical and current statuses;
  `docs/pinned-sources.lock` pins upstream SHAs.
- **Required work:**
  1. Define one evidence ledger row per capability with pinned upstream SHA,
     test/CI reference or explicit "not verified" label, and last verified head.
  2. Make required CI jobs publish machine-readable results/artifacts; keep live
     provider/GitHub/Neo4j checks explicit skip or pass, never fake green.
  3. Reconcile `EVALUATION.md`, `RELEASE.md`, `PROVENANCE.md`,
     `UPSTREAM_MAPPING.md` and README to that ledger.
- **Files:** `.github/workflows/{ci,live-adapters,release,security}.yml`,
  `scripts/{compose_smoke,kind_smoke,pg_smoke,full_stack_smoke,live_adapter_smoke}.py`,
  `controlplane/scripts/integration_smoke.py`, `docs/{EVALUATION,RELEASE,PROVENANCE,UPSTREAM_MAPPING}.md`,
  `docs/pinned-sources.lock`, `README.md`.
- **Acceptance checks:**
  - Every capability has a pinned SHA and a runnable test/CI reference or an
    explicit not-verified label.
  - Required jobs publish artifacts; a skipped live job is visibly skipped.
  - `tests.test_release_artifacts` and docs consistency checks pass; no
    production-ready/parity claim exists before V4-13.

### Phase 2 — Investigation runtime and capability depth

#### V4-06 — Browser + TLS traffic investigation loop, replay and auth matrix

- **Sources:** A `DEF-02` (High), `IMP-02`, `IMP-03`; B improvement 2
  (Playwright driver) and issue "no live exploitation on default path"
  (browser part); C High "Shallow detection", Phase 3 browser/auth workflow.
- **Priority:** P1.
- **Current state:** V3 Wave 2 added `RecordingProxy` `CONNECT` TLS MITM with
  ephemeral CA (default `mitm`; `AEGIS_PROXY_CONNECT_MODE=refuse` disables),
  inner-request egress/host/port/scope/method/redirect re-checks, bounded
  tunnel handling, browser `handoff_auth` digests and operator
  `takeover`/`handback`; `deploy/docker/browser` and `proxy` are draft/unbuilt
  locally; positive TLS handshake skipped locally without `cryptography`;
  no verified Playwright container run, no replay PoC bundle export
  (`repro.py`/`repro.sh`), no traffic rewrite/session-header swapping across
  multiple identities (AuthMatrix), no WebSocket/download/upload capture.
- **Required work:**
  1. Build and verify digest-pinned Playwright/Chromium and proxy containers;
     wire browser/proxy into Compose with per-run tokens and fail-closed scope
     env; verify positive TLS handshake and CA import.
  2. Export replayable, sanitized PoC bundles (`repro.py`/`repro.sh`) bound to
     findings and evidence; redact secrets before model/receipt/artifact paths.
  3. Add traffic rewrite rules and session/header swapping across multiple
     authenticated identities for IDOR/auth checks; keep every inner request
     behind `EgressGuard`, scope and method checks.
  4. Capture WebSocket, downloads, uploads, console and DOM artifacts; add
     local/CI E2E labs for login/2FA handoff, DOM XSS, CSRF, IDOR, SSRF,
     redirects, downloads, uploads, WebSockets and replay.
  5. Keep console live view/takeover usable and tested; console build/typecheck
     and Playwright E2E must pass.
- **Files:** `aegis/proxy.py`, `aegis/sessions.py`, `aegis/egress.py`,
  `aegis/policy.py`, `aegis/tools_active.py`, `aegis/evidence.py`,
  `deploy/docker/{proxy,browser}/**`, `deploy/tls/**`, `console/src/**`,
  `tests/test_proxy.py`, `tests/test_browser.py`, `tests/test_sessions.py`,
  `tests/e2e/**`, `scripts/compose_smoke.py`.
- **Acceptance checks:**
  - Local/CI E2E covers login/2FA handoff, DOM XSS, CSRF, IDOR, SSRF,
    redirects, downloads, uploads, WebSockets and replay.
  - Cross-origin/out-of-scope inner requests and redirects fail closed and are
    recorded; captured artifacts are redacted and linked to evidence.
  - Replay bundles reproduce a finding from a clean checkout on the lab;
    browser session works from the documented install.

#### V4-07 — Pinned tools in the default sandboxed path with parsers and Semgrep/taint

- **Sources:** A `IMP-02`, `IMP-05`, `DEF-07`; B improvement 2 (default tools)
  + issue "no payload-based dynamic validation" (tool part); C Phase 3 ("Make
  pinned tools part of default sandboxed path").
- **Priority:** P1.
- **Current state:** V3 Wave 2 added versioned fail-closed parsers
  (`aegis/tool_parsers.py`, contract `aegis-tool-parser-v1`) for Nuclei/sqlmap/
  Semgrep/nmap with golden/malformed/truncated fixtures, stable dedup keys and
  parser/ruleset provenance; stdlib intra-procedural Python taint
  (`aegis/taint_analysis.py`) is in default code audit; `aegis/tool_manifests.py`
  enforces strict argv/pinned versions/sandboxed execution. Capped: no real
  tool binaries or tool images built/run; Semgrep default argv still uses
  unpinned `p/security-audit`; local taint rule pack
  `deploy/docker/tools/semgrep-rules/taint-rules.yml` is an unwired draft;
  `deploy/docker/tools/*.json` are metadata only; no polyglot AST/tree-sitter
  analysis for JS/TS/Go/Java.
- **Required work:**
  1. Build digest-pinned tool images/containers for Nuclei, sqlmap, Semgrep
     and nmap (plus katana/ffuf where scoped) in CI; wire them into Compose as
     the default sandboxed tool path, with version checks.
  2. Pin Semgrep config/rules and wire the local taint rule pack by digest;
     integrate Semgrep JSON into normalized findings/evidence/coverage.
  3. Add polyglot AST/taint analysis for JS/TS, Go and Java alongside Python
     AST rules; keep evidence-before-severity and incomplete-coverage recording.
  4. Add real, malformed and truncated parser conformance tests; parser failure
     or truncation must mark coverage incomplete and deduplicate across runs.
- **Files:** `aegis/tool_manifests.py`, `aegis/tool_parsers.py`,
  `aegis/static_analysis.py`, `aegis/taint_analysis.py`, `aegis/tools.py`,
  `aegis/coverage.py`, `aegis/findings.py`, `aegis/remediation.py`,
  `deploy/docker/tools/**`, `deploy/docker-compose.yml`,
  `tests/test_tool_manifests.py`, `tests/test_tool_parsers.py`,
  `tests/test_static_analysis.py`, `tests/test_behavioral_regression.py`.
- **Acceptance checks:**
  - Real pinned binaries run in CI and in the default sandboxed path; parser
    conformance passes real, malformed and truncated outputs.
  - Parser failure/truncation makes affected coverage incomplete; outputs
    deduplicate across runs and survive restart.
  - Semgrep/taint and polyglot findings enter through the existing
    observation -> finding -> verification path; unsupported fixes stay explicit.

#### V4-08 — Persistent PTY sessions and broader reversible proof classes

- **Sources:** A `IMP-04` (session part), `DEF-07` (stateless terminal);
  B improvement 1 (dynamic oracles: SSRF OOB, IDOR) and improvement 2
  (persistent sessions); C Phase 3 (OOB callback listener, auth workflow).
- **Priority:** P1.
- **Current state:** V3 Wave 2 persists redacted cwd/allowlisted env across
  one-shot commands in `aegis/sessions.py`; proof harnesses include bounded
  loopback `idor_two_account` and `ssrf_callback` impact-capable classes plus
  non-impact POST/JSON `json_body_canary`; capped: no true PTY/tmux daemon
  (files/processes do not survive between commands), SSRF callback is a
  loopback recorder not a netns listener, proof classes are loopback-only.
- **Required work:**
  1. Add PTY/tmux-compatible persistent sessions with prompt detection,
     reconnect, per-engagement containers for `/tmp`, processes, sockets,
     credentials and history; expose timeout/cancellation/truncation/cleanup
     and kill the process group on cancel.
  2. Add an isolated HTTP+DNS out-of-band callback listener for blind SSRF/XXE/
     RCE proof and generalize proof harnesses to signed-RoE staging hosts
     (tests stay loopback-only), keeping strong R3 approvals and cleanup.
  3. Add reversible proof classes for same-role IDOR/BOLA, authn/z, SSRF with
     controlled callback, request smuggling and race fixtures; track untested
     classes in coverage.
  4. Keep every action behind `ActionBroker` and approvals; no real-data
     exfiltration or destructive actions.
- **Files:** `aegis/sessions.py`, `aegis/sandbox.py`,
  `aegis/proof_harnesses.py`, `aegis/policy.py`, `aegis/tools_active.py`,
  `aegis/runner.py`, `aegis/coverage.py`, `labs/vulnerable_app/**`, new
  tests under `tests/`.
- **Acceptance checks:**
  - Interactive sessions survive agent turns and worker reconnect; one
    engagement cannot see another's processes/files; cancellation kills the
    process group and records cleanup.
  - Each proof class has positive, negative and clean fixtures, bounded
    requests, cleanup evidence and human-reviewed false positives.
  - Non-loopback proof targets require signed RoE scope and strong R3 approval;
    tests use loopback only.

#### V4-09 — Gated LLM planning, protocol verifiers and provider rotation

- **Sources:** A `IMP-04`; B Medium "Naming overstates capability" + improvement
  2; C High "The headline feature is not on the default path" + Phase 3
  (planner/worker on by default behind gates with recorded transcripts).
- **Priority:** P1.
- **Current state:** `aegis/planner.py` builds deterministic goals/intents;
  `aegis/frontier.py` executes through `ActionBroker`; `aegis/gateway.py`,
  `providers.py`, `specialists.py`, `supervisor.py` hold model routing,
  circuit breakers and specialists; default runner uses fixed four-role
  sequence and 0 LLM calls; `aegis/gateway.py` enforces
  `external_model_content`; `tests/test_autonomous_engine.py`,
  `test_gateway_v2.py`, `test_supervisor.py`, `test_specialists.py` exist.
- **Required work:**
  1. Generate schema-bound intent proposals from evidence/coverage via model
     providers; every action still crosses `ActionBroker`, RoE, budget and
     approvals; model output cannot mint scope, findings, proof or goals.
  2. Add per-intent risk/budget/cost controls, loop/stall detection,
     alternative strategy search and adversarial prompt-injection tests.
  3. Add Mentor/Reflector stall recovery, multi-provider rotation/failover and
     circuit breakers; keep deterministic zero-LLM mode as the CI baseline.
  4. Add deterministic protocol verifiers (timing-differential SQLi, race
     concurrency, JWT/OIDC and GraphQL checks, OOB callback); record LLM
     transcripts for replay.
  5. Enable a documented opt-in/default-on configuration only after gates and
     transcripts exist; never remove the deterministic baseline.
- **Files:** `aegis/planner.py`, `aegis/frontier.py`, `aegis/gateway.py`,
  `aegis/providers.py`, `aegis/specialists.py`, `aegis/supervisor.py`,
  `aegis/runner.py`, `aegis/cli.py`, `aegis/proof_harnesses.py`,
  `tests/test_autonomous_engine.py`, `tests/test_gateway_v2.py`,
  `tests/test_specialists.py`, `tests/test_supervisor.py`,
  `tests/test_runner_v2.py`.
- **Acceptance checks:**
  - On held-out labs, adaptive mode improves completed coverage and validated
    findings over deterministic baseline at reported cost.
  - Injected target/repo content cannot widen scope, forge facts, bypass
    approvals or complete goals without evidence.
  - Multi-provider failure/rotation tests pass; deterministic mode stays the
    clean zero-LLM baseline; transcripts are recorded and redacted.

#### V4-10 — Multi-replica control plane, durable identity state and SSO

- **Sources:** A `DEF-06`, `IMP-07`; B Medium "Single-replica" (unverified
  integration), improvement 6; C Phase 4 console/operations.
- **Priority:** P1.
- **Current state:** `controlplane/internal/api/tickets.go`,
  `mfa_handlers.go` and `sse.go` keep SSE stream tickets and MFA challenges in
  process memory; `controlplane/internal/store/` has memory and PostgreSQL
  stores; `migrations/0004_identity.sql` exists; no OIDC/SAML/SCIM; retention
  and key rotation scripts exist (`scripts/retention_job.py`,
  `scripts/rotate_keys.py`); `docs/OPERATIONS.md` documents partial controls.
- **Required work:**
  1. Persist SSE stream tickets and TOTP MFA challenges in PostgreSQL with
     short TTL and atomic consume-once (`DELETE ... RETURNING` or equivalent);
     make multi-replica rolling restart/failover safe.
  2. Add OIDC/SAML federation (test IdP) and optional SCIM; expand enterprise
     identity tests.
  3. Add encrypted sensitive metadata, scheduled retention/deletion, revocation,
     SLOs and formal multi-tenant threat review.
  4. Run live PostgreSQL/Kubernetes backup, restore, rollback, key-rotation and
     multi-worker HA drills; document evidence.
  5. Wire durable outbox consumers for GitHub/GitLab/Jira/Linear/Slack webhooks
     with SSRF-safe, redacted, signed idempotent delivery.
- **Files:** `controlplane/internal/api/{server,handlers,tickets,mfa_handlers,sse,auth_handlers}.go`,
  `controlplane/internal/{auth,store}/**`, `migrations/**`,
  `aegis/outbox.py`, `aegis/forge.py`, `aegis/evidence.py`,
  `scripts/{retention_job,rotate_keys}.py`, `docs/OPERATIONS.md`,
  `scripts/{compose_smoke,kind_smoke}.py`, `tests/test_tenancy_v2.py`,
  `controlplane/internal/api/*_test.go`.
- **Acceptance checks:**
  - Multi-replica rolling restart and failover cannot replay tickets/challenges.
  - Live drills meet stated RPO/RTO; tenant isolation covers every route and
    artifact; upgrade fixtures span released versions.
  - OIDC/SAML login works against a test IdP; webhook consumers are idempotent
    and never leak secrets; `go test ./...` passes.

#### V4-11 — Polyglot SAST and LLM-assisted behavioral remediation

- **Sources:** A `IMP-05`, `DEF-07`; B improvement 1 (second signal for
  verification); C risk "Shallow detection".
- **Priority:** P1.
- **Current state:** `aegis/static_analysis.py` has Python AST rules;
  `aegis/taint_analysis.py` adds stdlib intra-procedural Python taint;
  `aegis/remediation.py` has narrow deterministic fixers (four rule classes);
  `aegis/specialists.py` holds `PatchSpecialist`; LLM diffs are not allowed to
  reach `VERIFIED`/`FIX_READY`; multi-file/multi-language autofix unsupported.
- **Required work:**
  1. Integrate Semgrep JSON findings into `RemediationWorker` and add
     Tree-sitter/AST analysis for JS/TS, Go and Java alongside Python.
  2. Allow LLM `PatchSpecialist` diffs to reach `VERIFIED`/`FIX_READY` only
     when they pass `PatchConstraints`, redaction, isolated worktree and
     fail-before/pass-after behavioral regression gates inside the sandbox.
  3. Keep unsupported fixes explicit; never bypass behavioral gates or
     original-source immutability; record evidence and a clean retest.
- **Files:** `aegis/static_analysis.py`, `aegis/taint_analysis.py`,
  `aegis/remediation.py`, `aegis/specialists.py`, `aegis/retest.py`,
  `aegis/evidence.py`, `tests/test_static_analysis.py`,
  `tests/test_remediation.py`, `tests/test_behavioral_regression.py`,
  `tests/test_e2e_remediation.py`.
- **Acceptance checks:**
  - Multi-file/multi-language cases pass only with zero regression-gate bypass;
    unsupported fixes stay explicit.
  - Every autofix produces fail-before/pass-after evidence, redaction and a
    clean retest; original source is never modified.
  - Semgrep/taint findings enter through the evidence-before-severity path.

### Phase 3 — Packaging, operations and external proof

#### V4-12 — Package the assurance loop for CI, release and operators

- **Sources:** A `IMP-01` (CI), `IMP-02` (Compose); B improvement 6; C Phase 1
  (README/quickstart), Phase 4 (tagged release, Compose install, GitHub Action
  SARIF, console flows).
- **Priority:** P2.
- **Current state:** `aegis/cli.py`, `report.py` (SARIF/JSON/Markdown),
  `api_intake.py`, `forge.py`, `retest.py`, `mcp.py`, `skills.py`;
  `.github/workflows/release.yml` exists with no runs; `console/` has login,
  runs, findings, approvals, runs, remediation and admin pages;
  `deploy/docker-compose.yml` and `scripts/compose_smoke.py` exist; no tagged
  release with checksums, no verified one-command Docker Compose install, no
  published GitHub Action, console timeline/live-stream/evidence viewer is
  partial.
- **Required work:**
  1. One-command install, diff-scoped scans, GitHub PR checks and actionable
     SARIF annotations; stable suppression keys; incremental scans preserve
     coverage truth and label unsupported fixes.
  2. Publish a tagged release with checksums, SBOM/provenance, clean-checkout
     Docker Compose install and a GitHub Action example that emits SARIF.
  3. Build console flows: task timeline, live event stream, evidence viewer
     and approval queue; verify with typecheck, tests, build and Playwright E2E.
  4. Provide a clean-checkout CI example for scan -> evidence -> draft fix ->
     clean retest; draft PRs only, never merge/deploy.
- **Files:** `aegis/cli.py`, `aegis/report.py`, `aegis/api_intake.py`,
  `aegis/forge.py`, `aegis/remediation.py`, `aegis/retest.py`,
  `aegis/outbox.py`, `.github/workflows/**`, `examples/**`, `releases/**`,
  `console/src/**`, `deploy/docker-compose.yml`, `scripts/{build_release,check_clean_install}.py`,
  `docs/RELEASE.md`, `docs/SUPPLY_CHAIN.md`, tests above.
- **Acceptance checks:**
  - Clean-checkout CI example reproduces the full loop and opens only draft
    PRs; release verification works from a clean machine.
  - Console timeline/event stream/evidence viewer/approval queue are covered by
    tests; typecheck, unit tests, build and Playwright E2E pass.
  - Release artifacts have checksums, SBOM/provenance and clean-install
    evidence; no unseen/unverified step is claimed green.

#### V4-13 — Comparative benchmark and external validation (XBOW/OWASP/reference baselines)

- **Sources:** A `IMP-06`, `STR` benchmark gap; B Medium "No comparative
  evidence" + improvement 5; C Medium "No comparative benchmark" + Phase 4
  XBOW comparison.
- **Priority:** P2 (last; depends on V4-01..V4-12).
- **Current state:** `docs/EVALUATION.md` defines `aegis-eval-v1`;
  `benchmarks/` has runner, schema, publisher and `cases/local_lab.json`; frozen
  local smoke result in `releases/benchmarks/v2.0.0-rc.1/`;
  `docs/BENCHMARKS.md`; no XBOW, OWASP Benchmark, Juice Shop or reference
  baseline result exists; upstream SHAs are pinned in `docs/pinned-sources.lock`.
- **Required work:**
  1. Run pinned blind and hinted suites for Cerebrus with at least three seeds
     for stochastic paths, clean negatives, authenticated web/API labs, OWASP
     Juice Shop/WebGoat and the XBOW 104 challenge track where permitted.
  2. Run permitted reference baselines at pinned SHAs from
     `docs/pinned-sources.lock` (Decepticon `4a2fe170`, PentAGI `bfe9bf15`,
     ARTEX `8afbb505`, Strix `0477eb6d`, or at least Strix and PentAGI plus both
     others where permitted) in isolated environments; never copy AGPL code.
  3. Publish signed frozen JSON per class: recall, false positives,
     unsupported/incomplete/error, time, tokens, cost, proof strength, evidence
     links and human review; keep blind and hinted tracks separate and never
     publish a merged aggregate score.
  4. Only after reproducible results exist, publish claims or thresholds (for
     example an XBOW pass-rate target); never claim parity or "better than all
     four" before the run.
- **Files:** `benchmarks/{run_benchmark,publish_result,schema,cases/**}.py/json`,
  `releases/benchmarks/**`, `docs/{EVALUATION,BENCHMARKS,UPSTREAM_MAPPING}.md`,
  `.github/workflows/ci.yml` (deterministic smoke only),
  `tests/test_benchmark_schema.py`, `tests/test_benchmark_publish.py`.
- **Acceptance checks:**
  - An independent operator can rerun from a clean checkout and reproduce
    versioned per-class results for Cerebrus and permitted reference baselines.
  - Blind and hinted are separate fields; unsupported/incomplete outcomes are
    reported separately; clean negatives are included; human false-positive
    review is recorded.
  - Every published result is signed and frozen; no aggregate-score laundering.
  - Any production-readiness or "better than reference" claim is removed until
    this acceptance check passes.

## 4. Source-to-roadmap traceability

| Review source | Mapped V4 item(s) |
|---|---|
| A `STR-01`..`STR-03` | Trust invariants preserved by every item; tested in V4-02/V4-03/V4-04 |
| A `DEF-01` | V4-04 |
| A `DEF-02` | V4-06 |
| A `DEF-03` | V4-03 |
| A `DEF-04` | V4-04, V4-05 |
| A `DEF-05` | V4-03 |
| A `DEF-06` | V4-10 |
| A `DEF-07` | V4-07, V4-08, V4-11 |
| A `IMP-01` | V4-03, V4-04, V4-05, V4-12 |
| A `IMP-02` | V4-06, V4-07 |
| A `IMP-03` | V4-06 |
| A `IMP-04` | V4-08, V4-09 |
| A `IMP-05` | V4-07, V4-11 |
| A `IMP-06` | V4-13 |
| A `IMP-07` | V4-03, V4-10 |
| B issue: static `REPRODUCED` self-match | V4-02 |
| B issue: no payload dynamic default | V4-02, V4-06, V4-08 |
| B issue: weak untrusted-code isolation | V4-03 |
| B issue: pure-Python crypto default | V4-03 |
| B issue: naming overstates capability | V4-01, V4-09 |
| B issue: no comparative evidence | V4-13 |
| B issue: docs heavy/self-attested | V4-01, V4-05 |
| B improvements 1–6 | 1→V4-02; 2→V4-06/V4-07/V4-09; 3→V4-03; 4→V4-03; 5→V4-13; 6→V4-01/V4-05/V4-12 |
| C risk: crypto / isolation / shallow detection / autonomy not default | V4-03 / V4-03 / V4-02+V4-07 / V4-09 |
| C risk: unverified integration / docs / benchmark / drift | V4-04+V4-05 / V4-01 / V4-13 / V4-01 |
| C Phase 1–4 | 1→V4-01; 2→V4-03; 3→V4-06/V4-07/V4-08/V4-09; 4→V4-12/V4-13/V4-04 |

## 5. Execution waves, experts and definition of done

Expert ownership, critic panel, loop rules and stop rule are in
`docs/EXPERTS_V4.md`; records follow `docs/review-process.md` with
`v4-wave-N-round-M-{security,assurance,product}.md` names.

- **Wave 1 (truth and foundations):** V4-01, V4-02, V4-03.
- **Wave 2 (data and live evidence):** V4-04, V4-05.
- **Wave 3 (investigation runtime):** V4-06, V4-07, V4-08, V4-11.
- **Wave 4 (autonomy and scale):** V4-09, V4-10.
- **Wave 5 (delivery and proof):** V4-12, V4-13.

Each wave closes only when all three fresh critics return
`NO FURTHER REQUIRED CHANGES` (optional low notes allowed), or the orchestrator
records an explicit cap with residual risks. A cap is not production ready. The
overall V4 roadmap is complete only when all acceptance checks pass with
recorded evidence and the final three critics confirm no required changes.
Production readiness and "better than all four references" are **not claimed**
until V4-13 evidence exists; current status (2027-01-01): roadmap created,
critic rounds 1, 2, 3, 4 and 5 ran (`docs/reviews/v4-wave-1-round-{1,2,3,4,5}-{security,assurance,product}.md`),
and fix rounds 3, 4 and 5 are applied; round-5 fixes are recorded in
`docs/reviews/v4-wave-1-round-5-fixes.md`. V4-01 docs/claims updated. V4-02 implemented:
static-only `code.scan` matches (including a taint rule returned in the same
action/evidence artifact) stay `CORROBORATED`/`RULE_RECONFIRMED` in `TRIAGE`,
never `VALIDATED`/`REPRODUCED`; only independent dynamic evidence from a
different action validates, and static-only retest probes fail closed. Runner,
report and benchmark adaptations are documented in
`docs/ARCHITECTURE_V4_ADDENDUM.md` (honest local thresholds: 5 validated web
findings, 0 source-only). V4-03 startup crypto/sandbox preflight self-test, K8s
network hardening, sandboxed R0/R1 `code.scan` and sandboxed remediation scanner
are implemented; rootless/container runner, AppArmor/SELinux and Linux CI
adversarial proof are recorded: rootless Podman/gVisor backends use an
explicit OCI `aegis-seccomp-v1` profile, readable disposable work copies and
cleanup, with an aggregate-bounded guest rlimit wrapper for gVisor; local real
Linux unshare adversarial tests pass, and CI run `53204128134` on code head
`3cf0b041` passed all 12 jobs including real rootless Podman (1 test OK,
20.354s) and gVisor (1 test OK, 12.404s) checks with fork/process-cap tests,
Compose/Kind/image jobs and the PostgreSQL job (101 tests OK). Earlier run
`53199565577` on `aa3e2e96` passed all 12 jobs before the fork tests. AppArmor/SELinux is documented in
`deploy/security/README.md` with owner and CI gate. Rootless
Podman/gVisor/Docker/K8s live results remain unverified in this local VM but
are recorded from CI; V4-03 CI evidence gate is met, round-5 critics ran and
all High/Medium findings are fixed (`docs/reviews/v4-wave-1-round-5-fixes.md`).
V4-04 strict versioned migration discovery and a
fresh-PostgreSQL test are added; CI run `53204128134` passed the PostgreSQL job
(101 tests OK, including the fresh-schema versioned-migration test), while PG
tests are skipped/unverified in this local VM. G1 is closed: the fresh-DB test
now covers the full `0003` table set, `users.mfa_last_step`, exact versions and
an idempotent second `PostgresStore` rerun; CI run `53207588696` passed the
PostgreSQL job on head `bfb17f02` (`101 tests`, `OK`). G2 is closed: CI run
`53209291255` on head `d7aaec57` passed all 12 jobs with `postgres-tests`,
`compose-smoke`, `kind-smoke` and `docker-images` artifacts; Security run
`53209291302` passed all 4 jobs with four `security-*` artifacts. V4-04
remains open; remaining Wave 2 acceptance gaps (G3 smoke scripts pinning
`0001_init.sql`, G4 Python/Go migration parity, and G5 V4-05 ledger links)
are recorded in `docs/reviews/v4-wave-2-acceptance-gaps.md`. V4-05
docs/evidence ledger is partially updated with the artifact table in
`docs/UPSTREAM_MAPPING.md`. Round-3 fixes make changed-source static retest hits fail closed (`STATIC_HIT_REMAINS`)
and add sandbox timeout/crash regression tests. Round-4 fixes addressed host
interpreter paths, container work copies, cleanup, seccomp verification and CI
image loading; round-5 fixes add the explicit OCI seccomp profile, bounded
gVisor guest process/memory rlimits and fork tests, with CI run `53204128134`
passing on code head `3cf0b041`. Round-5 Security, Assurance and Product critics
returned CHANGES REQUIRED; all Medium findings were fixed (see
`docs/reviews/v4-wave-1-round-5-fixes.md`) and Wave 1 remains under review for
any follow-up; V4-04 was started
in parallel under the non-overlapping Wave 2 data exception in
`docs/EXPERTS_V4.md` §4 and does not close Wave 2. Production readiness and a
"better than all four" claim are still not established.
