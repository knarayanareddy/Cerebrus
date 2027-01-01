# Cerebrus — AEGIS Production Roadmap V3 (merged from the 2026-12-31 review ZIPs)

Date: 2026-12-31. Base commit reviewed: `b0c8565c7fa665a1b62267337f8b17bb865243b5`
(`main`, after PR #7). Status: binding successor plan to `docs/ROADMAP_V2.md`.
This file merges both external review dashboards, removes duplicates, resolves the
ordering conflict, and maps every item to current files and acceptance checks.

Inputs (external attachments in this workspace, not committed to the repo):
- **Review A** — `cerebrus-repository-technical-review (1).zip`: 8 dimensions,
  10 findings (`F-01`..`F-10`), 12 recommendations (`R-01`..`R-12`). Static source and
  documentation review of commit `b0c8565`; no targets or upstream repos executed.
- **Review B** — `cerebrus-repository-technical-review.zip`: 10 code findings
  (`CF-STR-01`..`CF-STR-05`, `CF-GAP-01`..`CF-GAP-05`), 6 verification-ledger rows,
  8 roadmap items (`RM-01`..`RM-08`). Local test/verification snapshot plus code review.
- Historical context: `docs/ROADMAP_V2.md` and Wave 1–4 review records are closed for
  their original scope. V3 does not reopen them unless a new review finding identifies
  a remaining defect.

## 1. Shared verdict and honest boundary

Both reviews agree that Cerebrus has a differentiated trust spine: the signed RoE,
single `ActionBroker`, atomic single-use approvals, monotonic job fences, pinned-IP
egress, fail-before/pass-after remediation gate, and truthful truncation accounting
(Review B `CF-STR-01`..`CF-STR-05`; Review A `F-10`). Both also agree that discovery,
tooling, browser/traffic capture, adaptive planning and external evaluation are not
yet at reference depth, and that production readiness is not established.

This roadmap does not adopt the charter's excluded capabilities (C2, persistence,
lateral movement, credential dumping, evasion, destructive testing). "Better than the
four references" means proven, signed results on the authorized assessment scope in
`docs/PRODUCT_CHARTER.md` — never a feature-name claim. `AGENTS.md` rule 11 remains
binding: no "autonomous exploitation", "enterprise-grade" or "tamper-proof" wording.

## 2. Ordering conflict and resolution

The two reviews conflict on what must come first:

- Review A puts proof integrity (`R-01`), evaluation (`R-02`), **model-proposed
  autonomy (`R-03`)** and browser/traffic runtime (`R-04`) in P0, ahead of tooling,
  isolation and reliability.
- Review B puts **live verification (`RM-01`)**, MITM proxy + browser (`RM-02`) and
  default runtime hardening (`RM-03`) in P0; it puts live LLM autonomy (`RM-04`) in P1
  and the XBOW/OWASP head-to-head benchmark (`RM-07`) last in P2.

**Resolution — hybrid, foundation-first:**

1. **Proof integrity first (`V3-01`).** Review A is right that a signed proof whose
   oracle only checks raw reflection or an HTTP status difference can overstate impact.
   Fixing that semantics is a correctness defect and precedes new proof outputs,
   evaluation claims and benchmark publication.
2. **Review B's foundation-first order wins over Review A's autonomy-first P0.**
   Verification baseline (`V3-02`) and runtime hardening (`V3-03`) precede browser,
   proxy, tools and live LLM planning. A model-driven planner must not run before the
   broker, sandbox, browser, tool parsers and audit/frontier path are tested.
3. **Review A's evaluation work stays early as a contract and baseline (`V3-02`),
   but the head-to-head benchmark (`V3-12`) moves last.** The comparison depends on
   the tooling, proof classes, runtime and autonomy above it; publishing it earlier
   would produce stale or misleading numbers.
4. **Review B's `RM-07` and `RM-08` are not dropped.** They merge with Review A's
   `R-02`, `R-10` and `R-11` in `V3-09`, `V3-10` and `V3-12`.
5. **Operations, developer delivery and external validation stay after the core
   runtime.** They are required for production use but cannot substitute for it.

## 3. Merged roadmap (ordered)

Priorities: **P0** = required before any production-readiness claim; **P1** = required
for reference-grade capability; **P2** = required for sustained external proof and
operations. Order is execution order, not just priority.

### Phase 0 — Correctness and verified foundation

#### V3-01 — Make proof levels semantically true
- **Sources:** A `R-01`, `F-02`; B `CF-GAP-03` (proof-harness part).
- **Priority:** P0.
- **Wave 1 status (2026-12-31): PARTIAL / CAPPED.** The safety slice is
  implemented: contract `aegis-proof-v2` with `max_proof_level`/`impact_capable`;
  `xss_canary`/`reflected_canary`/`sql_canary` cap at `REPRODUCED`, `auth_diff`
  caps at `CORROBORATED`, all four are non-impact-capable and their impact claims
  fail closed in `verify_harness_payload()`/`record_proof()`; `aegis-proof-v1` and
  versionless payloads are rejected; forged-payload tests added. **Capped:** the
  class-specific browser-execution and two-identity IDOR impact oracles are NOT
  implemented in Wave 1; they are deferred to V3-04 and V3-06, and the acceptance
  checks below remain required. V3-01 is not complete and no class-specific
  impact oracle is claimed. See `docs/ARCHITECTURE_V3_ADDENDUM.md` §1.
- **Required work:**
  1. Downgrade reflection-only and simple auth/status oracles to `REPRODUCED` or
     `CORROBORATED`; they must never enter `IMPACT_DEMONSTRATED`.
  2. Reserve `IMPACT_DEMONSTRATED` for class-specific impact oracles: browser
     execution with a benign marker, or two identities with ownership assertions and
     equivalent-privilege negative controls for IDOR.
  3. Version every oracle contract (expected impact, negative control, cleanup) and
     reject stale/unknown versions in the trusted layer.
  4. Add mutation/false-proof tests proving the trusted layer rejects overstated
     payloads and requires two distinct proof actions and actors.
- **Files:** `aegis/proof_harnesses.py`, `aegis/findings.py`, `aegis/proof.py`,
  `aegis/tools_active.py`, `aegis/policy.py` (if manifest/preconditions change),
  `aegis/models.py` only if a deliberate documented contract change is required;
  `tests/test_proof_harness.py`, `tests/test_proof.py`,
  `tests/test_proof_plugins.py`, `tests/test_findings.py`, new
  `tests/test_proof_semantics.py`.
- **Acceptance checks:**
  - Reflection alone and simple status/body differences cannot reach
    `IMPACT_DEMONSTRATED`.
  - IDOR requires two principals, ownership assertions and equivalent-privilege
    controls; browser XSS requires browser execution evidence.
  - Tampered/overstated payloads are rejected by `record_proof` and mutation tests.
  - Existing lab proof contract and all Python tests still pass.

#### V3-02 — Establish a live verification baseline and truthful capability ledger
- **Sources:** B `RM-01`, `CF-GAP-04`; A `R-02` (contract/baseline part), `F-03`
  (labeling), `F-09` (operations evidence).
- **Priority:** P0.
- **Current state (audited 2026-12-31):** `.github/workflows/ci.yml` already defines
  and runs Python, PostgreSQL 16 + pgvector, Go, race, coverage, fuzz, console,
  Docker image build/scan, Compose smoke, kind smoke and Playwright E2E jobs;
  `security.yml` scans secrets/dependencies/images; `live-adapters.yml` is an opt-in
  scheduled live check; `release.yml` handles release artifacts. Review B's
  "static-only" row describes the local VM snapshot, not GitHub Actions. Still
  unverified in this VM: live LLM providers, live GitHub PR publish, live Neo4j and
  local Docker/Kubernetes. `README.md` / `docs/UPSTREAM_MAPPING.md` /
  `docs/RELEASE.md` carry mixed historical and current status labels.
- **Required work:**
  1. Keep all CI jobs green on the implementation head; record run IDs/digests in
     verification docs. Use `scripts/compose_smoke.py`, `scripts/kind_smoke.py`,
     `scripts/pg_smoke.py`, `controlplane/scripts/integration_smoke.py` and
     `scripts/live_adapter_smoke.py` as the named verification commands.
  2. Make the live-adapter workflow run and report real results when secrets are
     configured; otherwise show an explicit skip, never a green claim.
  3. Reconcile capability claims in `README.md`, `docs/EVALUATION.md`,
     `docs/RELEASE.md`, `docs/UPSTREAM_MAPPING.md` and `docs/PROVENANCE.md` with
     pinned SHAs in `docs/pinned-sources.lock` and current tests/CI runs.
  4. Align GitHub repository description and mode labels with actual behavior
     ("evidence-first authorized assessment"; deterministic default, optional
     autonomous planner) — not "Autonomous Hacking Agent for Red Team".
- **Files:** `.github/workflows/{ci,live-adapters,release,security}.yml`,
  `scripts/{compose_smoke,kind_smoke,pg_smoke,full_stack_smoke,live_adapter_smoke}.py`,
  `controlplane/scripts/integration_smoke.py`, `docs/{RELEASE,EVALUATION,UPSTREAM_MAPPING,PROVENANCE}.md`,
  `README.md`, `docs/pinned-sources.lock`.
- **Acceptance checks:**
  - CI and Security runs on the head pass every job, including Docker, Compose, Kind,
    PostgreSQL and Playwright E2E; run URLs are recorded.
  - Every capability row has a pinned upstream SHA and a repo test/CI reference or an
    explicit "not verified" label.
  - Live adapter job either passes with configured secrets or records an explicit
    skip; local-only limitations stay labeled unverified.
  - No current-behavior claim says production ready, parity, or best-of-four.
- **Wave 1 status (2026-12-31):** base `b0c8565` evidence remains labeled base-only
  (`CI 52787951375`, Security `52787951753`/`52955145272`, skipped live-adapter
  `52950928832`). Current implementation head `fb31356` (draft PR #8) passed CI
  run [53009034862](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034862)
  (all 11 jobs including PostgreSQL, Docker, Compose, Kind, Playwright E2E) and
  Security run [53009034779](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034779). Round-3 fix tree
  `9e82b147` (pushed as content-identical head `f57f59a4`, draft PR #8) passed CI
  run [53026607773](https://github.com/knarayanareddy/Cerebrus/actions/runs/53026607773)
  (all 11 jobs) and Security run [53026607802](https://github.com/knarayanareddy/Cerebrus/actions/runs/53026607802);
  see `docs/reviews/v3-wave-1-ci-verification.md`. Docs updated: `README.md`,
  `docs/EVALUATION.md`, `docs/RELEASE.md`, `docs/UPSTREAM_MAPPING.md`,
  `docs/PROVENANCE.md`. **Open manual action:** GitHub repository description.
- **Manual actions (human maintainer; not done by agents):**
  - [ ] Update the GitHub repository description from the stale
    `Autonomous Hacking Agent for Red Team` to accurate wording such as
    `Evidence-first authorized assessment platform (AEGIS)` (deterministic
    default, optional autonomous planner). Owner: repository maintainer.
    Verify: `gh api repos/knarayanareddy/Cerebrus --jq .description`. Do not
    change GitHub settings without maintainer authorization.

#### V3-03 — Make hardened runtime and constant-time crypto the production default
- **Sources:** A `R-06`, `F-05`; B `RM-03`, `CF-GAP-05`.
- **Priority:** P0.
- **Wave 2 status (2026-12-31): PARTIAL.** Production crypto mode
  (`AEGIS_REQUIRE_NATIVE_CRYPTO=1`) fails closed without native `cryptography`;
  production sandbox mode forces `aegis-seccomp-v1`, forbids insecure fallback,
  and fails closed when seccomp is unavailable; worker Dockerfile/K8s config set
  both modes; Linux seccomp ptrace/mount blocking tested in this VM. **Capped:**
  rootless Podman/gVisor, AppArmor/SELinux, K8s seccomp enforcement, parser
  isolation into unprivileged sandboxes and container image builds were not
  verified here; `cryptography` is not installed locally so native paths skipped.
- **Current state (after Wave 2 slices; still PARTIAL):** `aegis/crypto.py` uses
  optional `cryptography` with pure-Python fallback and fails closed in production
  mode without native crypto; `aegis/sandbox.py` exposes seccomp and
  rootless/gVisor helpers, and the Wave 2 worker image sets
  `AEGIS_SANDBOX_MODE=production` and `AEGIS_REQUIRE_NATIVE_CRYPTO=1` (CI builds
  passed on verified tree `ae8faad1`/head `1f3d3b64` (and earlier
  `22186a82`); runtime image behaviour is unverified locally);
  `aegis/tools.py`, `aegis/runner.py` and `aegis/agents.py` still run R0/R1
  parsers in-process (parser isolation is not done); `deploy/docker/worker.Dockerfile`
  and `controlplane.Dockerfile` define production images; `tests/test_crypto_native.py`,
  `tests/test_sandbox.py`, `tests/test_crypto.py` cover parts.
- **Required work:**
  1. Require the native `cryptography` backend in production/worker images and fail
     closed when unavailable; keep pure Python only for explicit dev/test use with a
     visible label.
  2. Wire seccomp-bpf (`aegis-seccomp-v1`), rootless Podman/gVisor or equivalent
     isolation as the default for Linux R2/R3 callers; fail closed when unavailable;
     keep an explicit local-only insecure mode for development, never remotely
     selectable.
  3. Move R0/R1 parsers out of the worker process into unprivileged sandboxes; add
     AppArmor/SELinux and egress-sidecar configuration.
  4. Add adversarial tests for escape paths, ptrace/mount/network/kernel surface,
     secret reads, DNS rebinding and fork/memory/disk exhaustion; run them on Linux
     CI (this macOS host cannot validate Linux namespaces/seccomp).
- **Files:** `aegis/crypto.py`, `aegis/sandbox.py`, `aegis/tools.py`,
  `aegis/runner.py`, `aegis/agents.py`, `aegis/worker.py`, `aegis/cli.py`,
  `deploy/docker/{worker,controlplane}.Dockerfile`, `deploy/k8s/*`,
  `tests/test_crypto.py`, `tests/test_crypto_native.py`, `tests/test_sandbox.py`,
  new/adversarial tests under `tests/`.
- **Acceptance checks:**
  - Production images contain native crypto and refuse pure-Python signing/AEAD.
  - Linux CI exercises seccomp and rootless/gVisor fail-closed behavior; blocked
    syscalls and cleanup are proven by adversarial tests.
  - A parser crash or resource exhaustion cannot take down the worker process.
  - No silent insecure fallback remains in shipped Linux callers.

### Phase 1 — Investigation runtime and tooling

#### V3-04 — Ship the browser + TLS traffic investigation loop
- **Sources:** A `R-04`, `F-04`; B `RM-02`, `CF-GAP-02`.
- **Priority:** P0.
- **Wave 2 status (2026-12-31): PARTIAL.** `RecordingProxy` gained ephemeral-CA
  TLS MITM `CONNECT` interception (lazy `cryptography`, fail closed when absent),
  per-inner-request origin/Host/pinned-IP/scope/method/redirect re-checks, tunnel
  timeout and malformed-framing rejection; browser `handoff_auth` stores only
  digests/single-use token and `takeover`/`handback` records + blocks agent
  actions while OPERATOR. **Capped:** positive TLS handshake path skipped locally
  (no `cryptography`), browser driver container/Playwright run, console live-view
  UI, WebSocket/download/upload capture and full E2E labs are not done/verified.
- **Current state (after Wave 2 slices; still PARTIAL):** `aegis/proxy.py` is a
  loopback recording forward proxy; Wave 2 adds `CONNECT` TLS MITM (default
  `mitm`; `AEGIS_PROXY_CONNECT_MODE=refuse` disables it) that needs native
  `cryptography` and fails closed without it (positive handshake unverified
  locally); `aegis/sessions.py` supports browser sessions with an external
  `BROWSER_DRIVER` and returns `BROWSER_UNAVAILABLE` otherwise, plus hand-off
  digests and operator takeover/hand-back control records that block agent
  browser actions; `deploy/docker/browser/{Dockerfile,browser_driver.py}` and
  `deploy/docker/proxy/` are draft/unbuilt locally; `console/` shows
  receipts/sessions; tests `test_proxy.py`, `test_browser.py`, `test_sessions.py`.
- **Required work:**
  1. Add a per-engagement ephemeral CA and TLS MITM `CONNECT` interception to
     `RecordingProxy`, re-checking pinned-IP egress, host/port/protocol/method and
     redirects on decrypted inner requests; block out-of-scope hosts fail-closed.
  2. Build and verify a digest-pinned Playwright/Chromium browser driver container
     with per-run tokens; make `browser.session` work out of the box when the
     container is enabled; add authenticated session hand-off and operator
     Take-over/Hand-back + live view.
  3. Capture request/response/WebSocket/DOM/console artifacts, redirects, downloads
     and uploads; redact secrets before evidence/model/receipt paths; bind artifacts
     to findings.
- **Files:** `aegis/proxy.py`, `aegis/sessions.py`, `aegis/egress.py`,
  `aegis/policy.py`, `aegis/tools_active.py`, `aegis/evidence.py`,
  `deploy/docker/proxy/**`, `deploy/docker/browser/**`, `deploy/tls/**`,
  `console/src/**`, `tests/test_proxy.py`, `tests/test_browser.py`,
  `tests/test_sessions.py`, `tests/e2e/**`, `scripts/compose_smoke.py`.
- **Acceptance checks:**
  - Local/CI end-to-end labs cover login/2FA hand-off, DOM XSS, CSRF, IDOR, SSRF,
    redirects, downloads, uploads, WebSockets and replay.
  - Cross-origin or out-of-scope requests and redirects fail closed at the inner
    request and are recorded.
  - Browser session works from the documented install; captured artifacts are
    redacted and linked to evidence.

#### V3-05 — Turn tool wrappers into verified integrations; add Semgrep/taint and gated autofix
- **Sources:** A `R-05`, `F-08`; B `RM-05`, `RM-06`, `CF-GAP-01`, `CF-GAP-03`.
- **Priority:** P1.
- **Wave 2 status (2026-12-31): PARTIAL.** Versioned fail-closed parsers
  (`aegis-tool-parser-v1`, `aegis/tool_parsers.py`) for Nuclei/sqlmap/Semgrep/nmap
  with golden/malformed/truncated fixtures, stable dedup keys, provenance and
  incomplete-coverage recording; stdlib intra-procedural Python taint rules
  (`aegis/taint_analysis.py`) added to default code audit; autofix regression
  gates hardened by tests. **Capped:** no real tool binaries or tool container
  images built/run; the Semgrep default argv uses the unpinned registry config
  `p/security-audit` and the local taint rule pack
  (`deploy/docker/tools/semgrep-rules/taint-rules.yml`) is an unwired draft with
  no digest (stdlib fallback only); multi-file LLM autofix remains unsupported.
- **Current state (after Wave 2 slices; still PARTIAL):** `aegis/tool_manifests.py`
  enforces strict argv, pinned versions and sandboxed execution; Wave 2 adds
  versioned fail-closed parsers (`aegis/tool_parsers.py`) for Nuclei/sqlmap/
  Semgrep/nmap with normalized findings/facts/assets/coverage, redaction and
  stable dedup keys; the default Semgrep registry config is unpinned and the
  local taint rule pack (`deploy/docker/tools/semgrep-rules/taint-rules.yml`) is
  an unwired draft; real tool binaries/tool images are not run/verified
  locally; `aegis/static_analysis.py` has Python AST rules; `aegis/tools.py` has
  line rules; `aegis/remediation.py` has narrow fixers;
  `deploy/docker/tools/*.json` are metadata only; `aegis/specialists.py` holds
  specialist helpers.
- **Required work:**
  1. Ship digest-pinned tool runtimes (Nuclei, sqlmap, Semgrep, nmap, plus
     katana/ffuf where scoped) in a dedicated sandbox image built in CI.
  2. Add versioned per-tool parsers with golden fixtures and malformed/partial/timeout
     handling; normalize to assets, facts, findings, evidence and coverage with stable
     dedup keys and parser/ruleset provenance.
  3. Integrate pinned Semgrep multi-language taint rules into default R0/R1 code
     audit alongside AST rules.
  4. Allow LLM `PatchSpecialist` patches only through `PatchConstraints`, redaction,
     isolated worktree and fail-before/pass-after behavioral regression gates.
- **Files:** `aegis/tool_manifests.py`, `aegis/static_analysis.py`, `aegis/tools.py`,
  `aegis/coverage.py`, `aegis/findings.py`, `aegis/remediation.py`,
  `aegis/specialists.py`, `deploy/docker/tools/**`, `deploy/docker/worker.Dockerfile`,
  `tests/test_tool_manifests.py`, `tests/test_static_analysis.py`,
  `tests/test_remediation.py`, `tests/test_behavioral_regression.py`.
- **Acceptance checks:**
  - Real pinned binaries run in CI; parser conformance passes real, malformed and
    truncated outputs.
  - Parser failure/truncation makes affected coverage incomplete; outputs deduplicate
    across runs and survive restart.
  - Semgrep/taint findings enter through the existing evidence-before-severity path.
  - LLM autofix supports multi-file/multi-language cases with zero regression-gate
    bypasses; unsupported fixes stay explicit.

#### V3-06 — Persistent isolated sessions and broader reversible proof classes
- **Sources:** A `R-08`, `R-09`, `F-04`, `F-05`; B `RM-05`, `CF-GAP-03`.
- **Priority:** P1.
- **Wave 2 status (2026-12-31): PARTIAL.** Persistent shell sessions persist
  redacted cwd/allowlisted env across turns/reconnects with per-run footer nonce
  marker parsing, cancellation and cleanup labels; two-account IDOR, SSRF callback
  and POST/JSON probe harnesses added on the pinned loopback lab only, with
  pinned fixture hash, same-origin/object binding and explicit proof-class
  coverage (unsupported classes stay visible). **Capped:** no true PTY/tmux
  daemon (each command is a one-shot sandbox namespace; files/processes do not
  survive), non-loopback/staging proof targets remain denied, SSRF callback is a
  loopback recorder not a netns listener.
- **Current state (after Wave 2 slices; still PARTIAL):** `aegis/sessions.py`
  runs one-shot terminal/Python and driver-backed browser sessions and persists
  redacted cwd/allowlisted env across turns; `aegis/proof_harnesses.py` is
  loopback-only: four non-impact reproduction/corroboration probes (including
  bounded POST/JSON `json_body_canary`) plus Wave 2 impact-capable
  `idor_two_account` and `ssrf_callback` on the pinned lab fixture only (no
  PTY/tmux daemon, no non-loopback proof target and no real out-of-band
  listener); `aegis/tools_active.py` has the pinned lab proof;
  `labs/vulnerable_app` is the only lab fixture; tests `test_sessions.py`,
  `test_proof_harness.py`, `test_tools_active.py`.
- **Required work:**
  1. Add PTY/tmux-compatible persistent sessions with prompt detection, reconnect,
     per-engagement containers for `/tmp`, processes, sockets, credentials and history;
     expose cancellation/timeout/truncation/cleanup.
  2. Generalize proof harnesses to signed-RoE authorized staging hosts (tests stay
     loopback-only) with POST/JSON bodies, two-account AuthMatrix IDOR and an internal
     OOB callback listener; keep strong R3 approvals and cleanup requirements.
  3. Add reversible proof classes: same-role IDOR/BOLA, authn/z, SSRF with controlled
     callback, request smuggling and race fixtures; use synthetic identities/data and
     explicit revert/cleanup contracts; track untested classes in coverage.
- **Files:** `aegis/sessions.py`, `aegis/sandbox.py`, `aegis/proof_harnesses.py`,
  `aegis/policy.py`, `aegis/tools_active.py`, `aegis/runner.py`,
  `aegis/coverage.py`, `labs/vulnerable_app/**`, new fixtures/tests under `tests/`.
  **Wave 2 ownership:** Browser & Traffic is the exclusive writer for
  `sessions.py`/`policy.py`; Runtime & Crypto owns `runner.py`; Sessions & Proof
  Coverage owns `proof_harnesses.py`, `tools_active.py`, labs and proof-class
  tests; see `docs/EXPERTS_V3.md` §2a.
- **Acceptance checks:**
  - Interactive tools survive agent turns and worker reconnect; one engagement
    cannot see another's processes/files; cancellation kills the process group and
    records cleanup.
  - Each proof class has positive, negative and clean fixtures, proof-specific
    acceptance, bounded requests, cleanup evidence and human-reviewed false positives.
  - Non-loopback proof targets require signed RoE scope and strong R3 approval; tests
    use loopback only.

### Phase 2 — Transactional assurance and adaptive autonomy

#### V3-07 — Make audit and frontier guarantees transactional and cross-process safe
- **Sources:** A `R-07`, `F-06`, `F-07`.
- **Priority:** P1.
- **Wave 1 status (2026-12-31): implemented, with PostgreSQL concurrency
  verification CI-only.** Event/gap handling now writes durable append-only
  `audit_gaps` markers and marks affected state `audit_degraded`; double failure
  fails closed with `AUDIT_WRITE_FAILED` and rolls back/does not leave unaudited
  state; `Frontier` requires store `capabilities()`/`STORE_CAP_ATOMIC_CHANGE`
  and fails closed unless explicit single-process `allow_process_local=True`;
  SQLite and PostgreSQL `atomic_change` are implemented; run manifests expose
  `audit_degraded`/`audit_gap_ids`/`audit_gaps`/`audit_status_error` and the
  schema/tests are updated. PostgreSQL concurrency, append-only trigger, stale-owner
  and active-fence tests passed in the PostgreSQL CI job on implementation head
  `fb31356` (CI run 53009034862); they remain skipped locally without a PostgreSQL
  server. Existing-document rollback is conditional compare-and-swap; failed-create
  guarded delete keeps a narrow cross-process check-then-delete window documented
  in the addendum.
  See `docs/ARCHITECTURE_V3_ADDENDUM.md` §§2–3 for the contract and the documented
  permanent-degradation/reconciliation cap.
- **Required work:**
  1. Co-commit planner/frontier state and events through a transactional outbox, or
     emit a durable audit-gap marker and surface degraded audit status in the run
     manifest.
  2. Expose a store capability for atomic compare-and-swap; fail closed in
     multi-worker mode when the adapter lacks it; implement it for PostgreSQL.
  3. Add two-process conformance and fault-injection tests (event-store failure,
     competing claims, stale owners, lease loss).
- **Files:** `aegis/planner.py`, `aegis/frontier.py`, `aegis/store.py`,
  `aegis/pgstore.py`, `aegis/outbox.py`, `aegis/runner.py` (degraded-audit manifest),
  tests above plus new two-process/fault-injection tests.
- **Acceptance checks:**
  - Fault injection cannot produce a silent audit gap; degraded audit status is
    visible.
  - Two competing processes never execute the same non-idempotent intent; stale
    owners cannot commit after lease loss.
  - Multi-worker mode refuses non-transactional store adapters fail-closed.

#### V3-08 — Add model-proposed planning with Mentor/Reflector and provider rotation
- **Sources:** A `R-03`, `F-03`; B `RM-04`.
- **Priority:** P1 (Review A P0, Review B P1 — placed after foundations per §2).
- **Current state:** `aegis/planner.py` builds deterministic goals/intents and
  `Frontier` executes behind `ActionBroker`; `aegis/gateway.py`, `aegis/providers.py`,
  `aegis/specialists.py`, `aegis/supervisor.py` exist; default runner uses fixed
  four-role sequence and 0 LLM calls; `tests/test_autonomous_engine.py`,
  `test_gateway_v2.py`, `test_specialists.py`, `test_supervisor.py`,
  `test_runner_v2.py`.
- **Required work:**
  1. Generate schema-bound intent proposals from evidence/coverage via model
     providers; every action still crosses `ActionBroker`, RoE, budget and approval
     gates; model output cannot mint scope, findings, proof or goals.
  2. Add per-intent risk, budget/cost controls, loop/stall detection, alternative
     strategy search and adversarial prompt-injection tests.
  3. Add Mentor/Reflector stall recovery and multi-LLM rotation/failover with circuit
     breakers; keep deterministic zero-LLM mode as the CI baseline.
  4. Label GitHub/repo mode descriptions accurately; publish held-out comparison
     against deterministic baseline.
- **Files:** `aegis/planner.py`, `aegis/gateway.py`, `aegis/providers.py`,
  `aegis/specialists.py`, `aegis/supervisor.py`, `aegis/runner.py`, `aegis/cli.py`,
  `tests/test_autonomous_engine.py`, `tests/test_gateway_v2.py`,
  `tests/test_specialists.py`, `tests/test_supervisor.py`, `tests/test_runner_v2.py`.
- **Acceptance checks:**
  - On held-out labs, adaptive mode improves completed coverage and validated
    findings over the deterministic baseline at reported cost.
  - Injected content cannot widen scope, forge facts, bypass approvals or complete
    goals without evidence.
  - Multi-provider failure/rotation tests pass; deterministic mode stays the clean
    zero-LLM baseline.

### Phase 3 — Operations, delivery and external proof

#### V3-09 — Close multi-replica, identity, tenancy and data-lifecycle gaps
- **Sources:** A `R-10`, `F-09`; B `RM-08`.
- **Priority:** P1 (Review A P1 / Review B P2 — merged because shared state blocks
  production deployment).
- **Current state:** `controlplane/internal/api/tickets.go` and `mfa_handlers.go`
  hold SSE tickets/MFA challenges in process memory; `controlplane/internal/store/`
  has memory and PostgreSQL stores; `migrations/0004_identity.sql` exists; no
  OIDC/SAML/SCIM; `aegis/evidence.py`, `scripts/retention_job.py`,
  `scripts/rotate_keys.py`, `docs/OPERATIONS.md` cover partial data controls;
  `tests/test_tenancy_v2.py`, `controlplane/internal/api/identity_test.go` exist.
- **Required work:**
  1. Move stream tickets, MFA challenges, dedup/state into PostgreSQL/Redis atomic
     storage; implement OIDC/SAML federation and optional SCIM; expand enterprise
     identity tests.
  2. Add encrypted sensitive metadata, scheduled retention/deletion, revocation,
     SLOs and formal multi-tenant threat review.
  3. Run live PostgreSQL/Kubernetes backup, restore, rollback, key-rotation and
     multi-worker HA drills; document evidence.
  4. Wire durable outbox consumers for GitHub/GitLab/Jira/Linear/Slack webhooks with
     SSRF-safe, redacted, signed idempotent delivery.
- **Files:** `controlplane/internal/api/{server,handlers,tickets,mfa_handlers}.go`,
  `controlplane/internal/{auth,store}/**`, `migrations/**`,
  `aegis/outbox.py`, `aegis/forge.py`, `aegis/evidence.py`,
  `scripts/{retention_job,rotate_keys}.py`, `docs/OPERATIONS.md`,
  `scripts/compose_smoke.py`, `scripts/kind_smoke.py`, `tests/test_tenancy_v2.py`,
  `controlplane/internal/api/*_test.go`.
- **Acceptance checks:**
  - Multi-replica rolling restart and failover cannot replay tickets/challenges.
  - Live drills meet stated RPO/RTO; tenant isolation covers every route/artifact;
    upgrade fixtures span released versions.
  - OIDC/SAML login works against a test IdP; webhook consumers are idempotent and
    never leak secrets.

#### V3-10 — Package the assurance loop for CI and remediation owners
- **Sources:** A `R-11`, `F-01`, `F-08`; B `RM-08` (PR diff-scoped CI part).
- **Priority:** P2.
- **Current state:** `aegis/cli.py`, `aegis/report.py`, `aegis/api_intake.py`,
  `aegis/mcp.py`, `aegis/skills.py`, `aegis/forge.py`, `aegis/remediation.py`,
  `aegis/retest.py`; GitHub workflow CI; SARIF output exists in report path;
  `tests/test_report.py`, `test_cli.py`, `test_cli_remediation.py`,
  `test_e2e_remediation.py`, `test_forge.py`.
- **Required work:**
  1. One-command install, diff-scoped scans, GitHub PR checks and actionable SARIF
     annotations; stable suppression keys; incremental scans that preserve coverage
     truth and label unsupported fixes.
  2. Expand behavioral fixers only where fail-before/pass-after tests are possible.
  3. Add SSRF-safe, redacted Jira/Slack/webhook delivery with idempotent outbox.
  4. Provide a clean-checkout CI example for scan → evidence → draft fix → clean
     retest.
- **Files:** `aegis/cli.py`, `aegis/report.py`, `aegis/api_intake.py`,
  `aegis/forge.py`, `aegis/remediation.py`, `aegis/retest.py`, `aegis/outbox.py`,
  `.github/workflows/**`, `examples/**`, `docs/RELEASE.md`, tests above.
- **Acceptance checks:**
  - Clean-checkout CI example reproduces the full loop and opens only draft PRs.
  - Unsupported fixes remain explicit; incremental scans keep coverage truth and
    stable suppression keys.
  - Notifications are redacted, SSRF-safe, signed and idempotent.

#### V3-11 — Earn external validation and operational maturity
- **Sources:** A `R-12`, `F-05`, `F-09`.
- **Priority:** P2.
- **Current state:** `docs/RELEASE.md`, `docs/OPERATIONS.md`, `docs/SUPPLY_CHAIN.md`,
  `docs/PROVENANCE.md`, `docs/THREAT_MODEL.md`; `.github/workflows/{release,security}.yml`;
  `scripts/{build_release,check_clean_install,scan_secrets,check_exceptions}.py`;
  `releases/`; `docs/reviews/`; no independent external review, public sample
  engagements or third-party deployment record.
- **Required work:**
  1. Commission independent architecture, sandbox and cryptographic review; link
     immutable commits and fix remediations.
  2. Publish signed releases, SBOM/provenance, resolved advisories, upgrade history,
     support policy and responsible-disclosure process.
  3. Create public sample engagements and at least one third-party production-like
     deployment completing the documented drill suite.
- **Files:** `docs/{RELEASE,OPERATIONS,SUPPLY_CHAIN,PROVENANCE,THREAT_MODEL}.md`,
  `docs/reviews/**` (new external records), `.github/workflows/{release,security}.yml`,
  `scripts/build_release.py`, `scripts/check_clean_install.py`, `releases/**`,
  `security/**`.
- **Acceptance checks:**
  - External reports and fixes link to immutable commits; release verification works
    from a clean machine.
  - A third-party production-like deployment records passing drill results.
  - Published claims match verified evidence and keep unresolved caps labeled.

#### V3-12 — Run and publish the comparative benchmark (XBOW 104, OWASP, four baselines)
- **Sources:** A `R-02`, `F-01`; B `RM-07`, `CF-GAP-04`.
- **Priority:** P2 (Review A P0 / Review B P2 — placed last per §2 because it needs
  the runtime, proof and tooling above).
- **Current state:** `docs/EVALUATION.md` defines `aegis-eval-v1`; `benchmarks/`
  has runner, schema, publisher, `cases/local_lab.json`; frozen local smoke result
  in `releases/benchmarks/v2.0.0-rc.1/`; `docs/BENCHMARKS.md`; no XBOW, OWASP or
  reference baseline result exists. Existing smoke: blind 2 pass / 1 unsupported,
  hinted 1 pass, one local fixture, one seed, 0 model calls.
- **Required work:**
  1. Run pinned blind and hinted suites for Cerebrus with at least three seeds for
     stochastic paths, plus clean negatives, authenticated web/API labs, OWASP Juice
     Shop/WebGoat and the XBOW 104 challenge track where permitted.
  2. Run permitted reference baselines at pinned SHAs from
     `docs/pinned-sources.lock` in isolated environments; never copy AGPL code.
  3. Publish signed frozen JSON per class: recall, false positives,
     unsupported/incomplete/error, time, tokens, cost, proof strength, evidence links
     and human review; keep blind and hinted tracks separate and never publish a
     merged aggregate score.
  4. Only after reproducible results exist, publish claims or thresholds (for example
     an XBOW pass-rate target); never claim parity before the run.
- **Files:** `benchmarks/{run_benchmark,publish_result,schema,cases/**}.py/json`,
  `releases/benchmarks/**`, `docs/{EVALUATION,BENCHMARKS,UPSTREAM_MAPPING}.md`,
  `.github/workflows/ci.yml` (deterministic smoke only), `tests/test_benchmark_schema.py`,
  `tests/test_benchmark_publish.py`.
- **Acceptance checks:**
  - An independent operator can rerun from a clean checkout and reproduce versioned
    per-class results for Cerebrus and permitted reference baselines.
  - Blind and hinted are separate fields; unsupported/incomplete outcomes are
    reported separately; clean negatives are included; human false-positive review
    is recorded.
  - Every published result is signed and frozen; no aggregate-score laundering.
  - Any production-readiness or "better than reference" claim is removed until this
    acceptance check passes.

## 4. Source-to-roadmap traceability

| Source | Mapped V3 item(s) |
|---|---|
| A `R-01` / `F-02` | V3-01 |
| A `R-02` / `F-01` | V3-02 (baseline), V3-12 (comparative) |
| A `R-03` / `F-03` | V3-08, V3-02 (labels) |
| A `R-04` / `F-04` | V3-04, V3-06 |
| A `R-05` / `F-08` | V3-05, V3-10 |
| A `R-06` / `F-05` | V3-03, V3-06 |
| A `R-07` / `F-06`, `F-07` | V3-07 |
| A `R-08` / `F-04`, `F-05` | V3-06 |
| A `R-09` / `F-01`, `F-02` | V3-06, V3-12 |
| A `R-10` / `F-09` | V3-09 |
| A `R-11` / `F-01`, `F-08` | V3-10 |
| A `R-12` / `F-05`, `F-09` | V3-11 |
| A `F-10` (strength) | Invariant preserved by all items |
| B `RM-01` / `CF-GAP-04` | V3-02, V3-12 |
| B `RM-02` / `CF-GAP-02` | V3-04 |
| B `RM-03` / `CF-GAP-05` | V3-03 |
| B `RM-04` | V3-08 |
| B `RM-05` / `CF-GAP-03` | V3-05, V3-06 |
| B `RM-06` / `CF-GAP-01` | V3-05 |
| B `RM-07` | V3-12 |
| B `RM-08` | V3-09, V3-10 |
| B `CF-STR-01`..`CF-STR-05` | Trust invariants; must not regress in any item |

## 5. Execution waves and definition of done

The expert panel and review loop are in `docs/EXPERTS_V3.md`; records follow
`docs/review-process.md` with `v3-wave-N-round-M-*` names.

- **Wave 1 (foundation):** V3-01, V3-02, V3-07.
- **Wave 2 (runtime):** V3-03, V3-04, V3-05, V3-06.
- **Wave 3 (autonomy/operations):** V3-08, V3-09.
- **Wave 4 (delivery/proof):** V3-10, V3-11, V3-12.

Each wave closes only when all three fresh critics return
`NO FURTHER REQUIRED CHANGES` (optional low notes allowed), or the orchestrator records
an explicit cap with residual risks. A cap is not "production ready". The overall V3
roadmap is complete only when all acceptance checks pass with recorded evidence and
the final three critics confirm no required changes.

**Honest current status (2026-12-31):** V3 roadmap is created.

- **Wave 1 (V3-01/V3-02/V3-07):** round-3 runner/audit fixes are in
  `9e82b147`, pushed as content-identical head `f57f59a4` (draft PR #8). CI run
  53026607773 (all 11 jobs) and Security run 53026607802 passed on that tree.
  V3-01 remains **PARTIAL / CAPPED** (class-specific impact oracles now exist
  only as bounded loopback fixtures in Wave 2; browser-execution impact oracle
  is still not implemented). V3-07 PostgreSQL concurrency/append-only/fence tests
  passed in CI on the prior head `fb31356`; audit-gap reconciliation remains a
  documented cap. Fresh round-4 critics for Wave 1 were not run. The GitHub
  repository description update remains an open human-maintainer action.
- **Wave 2 (V3-03/V3-04/V3-05/V3-06):** partial slices implemented; verified
  Wave 2 code tree `ae8faad1` (equal to local `b4b80d18`) was pushed on draft
  PR #8 as head `1f3d3b64` over `9e82b147`; CI run `53143927342` (all 11 jobs)
  and Security run `53143927358` (4 jobs) passed. Earlier head `429d044e`
  passed CI `53142113525` and Security `53142113545`; earlier head `22186a82`
  passed CI `53135901640` and Security `53135901648`; intermediate head
  `08aa0aeb` failed the Trivy image scan before the worker and proxy images
  pinned `cryptography==51.0.1`. Commits after `1f3d3b64` are documentation/
  provenance-only and change only docs files, not Wave 2 code files; the
  verified code snapshot is tree `ae8faad1` at head `1f3d3b64`. The branch's
  current head and its CI/Security run IDs are in GitHub branch history. Round-1 and round-2
  Security, Correctness & Assurance and Product critics all returned `CHANGES
  REQUIRED`; their High/Medium findings were fixed (round-2 fixes in
  `0276f1c9`). Round-3 Security and Correctness & Assurance returned `NO
  FURTHER REQUIRED CHANGES`, and Product returned `CHANGES REQUIRED` (PR2R3-1
  fixed in `e53ea7e2`). Round-4 Security and Correctness & Assurance returned
  `NO FURTHER REQUIRED CHANGES`, and Product returned `CHANGES REQUIRED`
  (PR2R4-1 fixed and pushed as head `1f3d3b64`; see
  `docs/reviews/v3-wave-2-round-4-fixes.md`). Round-5 Product returned `CHANGES
  REQUIRED` (PR2R5-1 provenance wording, updated in a docs-only commit after
  `1f3d3b64`; see `docs/reviews/v3-wave-2-round-5-fixes.md`). The local full
  Python suite on `0276f1c9` ran 1203 tests OK (15 skipped). Wave 2 is **not
  closed** until a fresh Product critic returns `NO FURTHER REQUIRED CHANGES`;
  all items are **PARTIAL** with the caps listed above.
- **Waves 3–4 (V3-08..V3-12):** **not started**.
- Production readiness and "better than all four references" are **not
  established** and must not be claimed.
