# Cerebrus — AEGIS v1.0 Threat Model

Date: 2026-12-29. Scope: the v1.0 repository: Python core and CLI, crypto, OS sandbox, R2/R3
tools, proof flow, remediation/forge/retest, LLM gateway/specialists, memory/graph, MCP,
skills, baseline/watch/telemetry, PostgreSQL adapters, Go control plane, Python worker,
React console and deployment manifests. Extends the v0.1 threat model.

## 1. Assets to protect

1. Target availability and integrity (no out-of-scope, destructive or real-data actions).
2. Scope integrity: the signed RoE defines what may be touched.
3. Evidence integrity and (optionally) confidentiality.
4. Secrets in source, HTTP responses, logs, prompts, telemetry and renders.
5. Operator signing key (trust root for RoE, approvals, bundle signatures and derived
   evidence encryption key).
6. Audit trail (append-only decisions/events, transactional outbox).
7. Host filesystem, host network, host credentials and other tenants' data.
8. Control-plane users, sessions, API tokens and the job queue.
9. Human reviewers: reports, viewer and console must not execute or be steered by injected
   content.
10. Local git repositories and remote GitHub repositories (draft PRs only; no merges or
    protected-branch writes).

## 2. Trust boundaries

| Boundary | What crosses it | Trust |
|---|---|---|
| Operator CLI / HTTP client ↔ control plane | Commands, RoE JSON, run options, credentials | Input validated; authenticated user is trusted within role. TLS expected in front. |
| Control plane ↔ PostgreSQL | Documents, events, outbox, jobs, users, tokens, memories | Shared trusted database; single-tenant deployment. SQL is parameterized. |
| Control plane ↔ worker | Job payloads stored in PostgreSQL | Workers validate payload shape and re-verify RoE/proof rules. Control plane holds no operator key; worker signs approvals. |
| Worker ↔ evidence store / filesystem | Artifacts, worktrees, run outputs | Worker host is trusted; paths are validated; sandbox hides host files from R2/R3 code. |
| Operator key ↔ worker/CLI process | Ed25519 seed or HMAC key | File mode 0600, permission checked on load; never logged or stored in the DB; control plane never holds it. |
| Policy gate ↔ tool handlers | Normalized actions, decisions, approvals, budget | Gate output is authoritative; tools run only after a recorded ALLOW; R2/R3 require signed single-use approvals. |
| Broker ↔ OS sandbox | Command/code/proof request, asset copy | Untrusted execution inside namespaces/chroot with no host network and minimal filesystem. |
| Process ↔ target network | HTTP requests/responses | Target responses are hostile data. |
| Source root ↔ tools / remediation | Repository files, generated diff | Untrusted content; path containment, symlink refusal, fresh worktree copy; original never modified. |
| Control plane / CLI ↔ model providers | Redacted prompts, model output | Providers are external; RoE `external_model_content` policy enforced; output untrusted and fenced. |
| MCP client ↔ external MCP server | Tools, calls, results | External server is untrusted; allowlist only, schema checks, redaction, R2/R3 gating. |
| Skill pack ↔ loader | Manifest, text, patterns | Data only, Ed25519 signature + trust anchor + file hashes; cannot grant tools or change scope; no code imported. |
| Worker ↔ GitHub API | Branch, blobs/tree/commit, draft PR | Token from environment; draft only; never merge/deploy/review/protection; no protected branch as head; rollback on failure. |
| Worker ↔ Neo4j | Parameterized Cypher statements | Optional; HTTPS required for non-loopback; credentials from environment; not on the default scan path. |
| Telemetry ↔ OTLP collector | Spans/metrics/logs | Attributes redacted and truncated; no message content; disabled by default; network failure never raises. |
| Reviewer browser ↔ console | Session token (sessionStorage), API/SSE | React escaping only (no `dangerouslySetInnerHTML`), RBAC on API, CSP, token never in localStorage. |

## 3. Abuse cases and mitigations in v1.0

| # | Abuse case | Mitigation | Residual risk |
|---|---|---|---|
| 1 | Scope escape via URL/repo | Policy + egress guard + pre-flight; host/CIDR/repo plus optional port/protocol/method scope entries (see section 3a); redirects re-checked per hop; DNS answers re-resolved and all checked per request | No network sidecar re-check at connect time (planned V2-10); legacy malformed patterns are still ignored (unchanged), while invalid new-syntax scope entries fail closed |
| 2 | URL parser confusion | Strict canonical parser (`scope.py`) | None known in tested forms |
| 3 | DNS rebinding / mixed answers | Full answer-set checks, pinned IP, redirect re-checks | No sidecar re-check during connection |
| 4 | R2/R3 action without approval or with weak R3 approval | R2 requires matching signed approval; R3 requires `strong`; approvals bind tenant, engagement, action hash, RoE revision and strength; single-use; atomic conditional update on PostgreSQL | Shared key if operator chooses HMAC; no external IdP/MFA |
| 5 | Proof upgrade without real impact | `record_proof` re-reads both proof artifacts in trusted code: only impact-capable `proof.lab_demo` currently can supply `impact_demonstrated: true`; under `aegis-proof-v2` the four `proof.harness` plugins are `impact_capable=False` (`xss_canary`/`reflected_canary`/`sql_canary` cap at `REPRODUCED`, `auth_diff` caps at `CORROBORATED`) and their impact claims fail closed. Trusted checks still require two distinct actions and actors, `cleanup: sandbox_destroyed`, matching rule/asset/finding and independence from discovery; harness output derives `rule_id` from the stored finding and disables redirect following | Lab fixture only for `proof.lab_demo`; weak harness classes are loopback-only, reversible and bounded; class-specific browser-execution and two-identity IDOR impact oracles are deferred to V3-04/V3-06; pinned hash must be updated when the lab changes |
| 6 | Proof approval replay across findings | `proof.lab_demo` params include `finding_id` and pinned `source_sha256`, so the signed action hash binds the finding and source | Other tools' actions bind target, not semantic intent |
| 7 | Sandbox escape / host read / network egress | User+mount+PID+net+IPC+UTS namespaces, pivot_root/chroot with minimal runtime dirs, read-only work copy, loopback-only when requested, rlimits, timeout kill, scratch cleanup; fail closed if unavailable. Production (`AEGIS_SANDBOX_MODE=production`) requires seccomp `aegis-seccomp-v1`, blocks mount/namespace/module/ptrace/bpf/keyring/io_uring/userfaultfd/perf/clock syscalls,   and can select `AEGIS_SANDBOX_BACKEND=rootless-podman|rootless-gvisor` with `AEGIS_SANDBOX_IMAGE`; missing runtime/image or failed startup probe fails closed, and rootful docker is never substituted. Container backends receive an explicit OCI `aegis-seccomp-v1` seccomp profile (blocked escape syscalls and denied clone namespace flags; `clone3` returns ENOSYS); gVisor uses `--runtime-flag ignore-cgroups` (rootless cgroups unavailable in CI) with a guest wrapper capping guest processes at <=4 and splitting `max_memory_mb` across per-process RLIMIT_AS (sum of guest address-space limits <= `max_memory_mb`) plus per-process RLIMIT_CPU/NPROC/FSIZE and external wall-clock timeout; gVisor Sentry host overhead is outside guest rlimits. The probe requires `Seccomp: 2` plus mount denial. R0/R1 `code.scan` and remediation parsing run in the sandbox child using `python3` inside the sandbox rootfs/image. Local Linux real-unshare adversarial tests pass for blocked syscalls, secret/escape reads, DNS/outbound network, fork/memory/disk exhaustion and cleanup | Shares host kernel for default unshare backend; rootless Podman/gVisor real adversarial checks passed in CI run `53204128134` on code head `3cf0b041`, including fork/process-count limits for both backends and gVisor multi-child shared memory-budget checks (Docker/K8s/Compose jobs also passed in that run but were not run in this VM); earlier run `53199565577` on `aa3e2e96` passed the pre-fork checks; loopback networking is rejected for containers; host AppArmor/SELinux is an explicit documented scope decision (`deploy/security/README.md`, owner Runtime & Crypto) |
| 8 | R3 proof tool on non-lab code | Loopback-only host, lab marker `AegisVulnLab/0.1`, SHA-256 pinned to `LAB_APP_SHA256` | Requires maintaining the pinned hash |
| 9 | Remediation edits unrelated code, adds dependencies or secrets | Fresh worktree copy; exact narrow fixers for four rules; max files/lines; changed-file allowlist; no new dependency lines; secret scan and rule re-scan; generated regression test and project tests in sandbox | Deterministic fixers cover only narrow patterns; unsupported rules rejected; no LLM-driven rewrite is auto-applied |
| 10 | Draft PR merged or protected branch modified | Forge never calls merge/deploy/review/protection; head branch is prefixed `aegis/fix-` and differs from base; `draft: true` verified; local forge never pushes; token never logged | Token permissions are the GitHub identity's permissions; use a narrowly scoped bot token |
| 11 | Forged retest / FIXED without change | `FindingService._check_fixed` validates the retest wrapper or legacy run: COMPLETED, distinct engagement/tenant/run, explicit comparison booleans, discovery/retest digests, changed source digest, fresh valid evidence from new actions | Retest supports file/rule findings; other findings go to CANNOT_CONFIRM |
| 12 | RoE data policy bypass through LLM | Gateway enforces `external_model_content`: `redacted` (mandatory redaction), `none` (no external providers; local allowed, redacted), anything else (deny all); specialists bind the policy | Pattern redaction is not perfect; do not send secrets to providers |
| 13 | Prompt injection from repo/target content into LLM | Built-in agents never call models; specialist input is fenced; JSON/size/depth checks; output untrusted and not persisted as authoritative state | Output can still be wrong; operator must review suggestions |
| 14 | Cross-tenant approval/evidence/memory leak | Approvals list no longer used; broker filters by tenant + engagement; memory SQL/tenant filters; Go non-admin exact tenant match (empty tenant admin-only); evidence tenant checks | Single-tenant deployment in v1; multi-tenant hosting needs review |
| 15 | Unauthorized control-plane action | Scrypt hashes, hashed tokens, login rate limit, RBAC on every `/api/v1` route, 401/403 defaults, JSON body limits, security headers, request IDs, redacted logs; token scopes can only reduce a role, and `tenant:<id>` token scopes are **admin-only** (non-admins cannot mint cross-tenant tokens); Wave 4 adds TOTP MFA, single-use SSE tickets (no URL tokens) and authenticated `/metrics` (see row 32) | Single-tenant; OIDC/SAML not implemented; SSE tickets/MFA challenges are in-process (single-replica); live PostgreSQL/TLS unverified here |
| 16 | Job queue poisoning / stuck jobs | Worker validates payloads and re-verifies RoE; leases with heartbeat, reclaim with max attempts, retry endpoint; stale `from_status` rejection; approval signing stays in worker. Every claim/reclaim/retry bumps a monotonic `fence_token` (`migrations/0002_job_fence.sql`); worker and fenced store writes check it and a stale attempt gets `StaleFenceError` and writes nothing. The worker heartbeat sets a lost-lease event; further worker steps and broker actions stop with `STALE_FENCE_TOKEN`. Draft-PR publishing and outbox delivery use durable idempotency records (`job_side_effects`, `outbox_deliveries`) with bounded retry and stale-claim reclaim; forge returns the same PR on retry and refuses a closed draft | A scan already inside one long action stops at its next lease check or store write; live PostgreSQL fencing/side-effect/receipt SQL was not executed in this VM (the CI postgres job runs `tests.test_job_fence`; locally these tests skip); exactly-once external side effects depend on the remote API's own idempotency behavior |
| 17 | Tampered baseline suppresses real findings | Only `FALSE_POSITIVE`/`ACCEPTED_RISK` with trusted dedup keys; no title matching; signed baseline verified on run (invalid -> exit 5); unsigned baseline must be supplied explicitly | Unsigned baselines rely on CI file control |
| 18 | Malicious skill pack / MCP server | Skill: Ed25519 signature, trust anchor required by CLI, file hashes, symlink/path checks, no code imported, tool intersection, R4 rejected. MCP server: allowlist + broker; client: untrusted server, size/time limits, redaction, R3 adapter | Users can pass `--allow-untrusted` deliberately; external MCP tools are inherently high risk |
| 19 | Evidence confidentiality at rest | Opt-in ChaCha20-Poly1305 with key derived from operator key via HKDF; AAD binds raw vs redacted stream; tamper/wrong key fails. Versioned labels: legacy `AEGIS1` (`chacha20-poly1305`), `AEGIS2` with explicit label (`chacha20-poly1305:v2:pure|native`); unknown labels fail closed. Optional native `cryptography` backend (no job/model input selects it; unavailable native fails closed); legacy bundles still verify. New encryptions default to the versioned `AEGIS2` label; legacy `AEGIS1` stays readable and verifiable. Key rotation: `EvidenceStore(previous_cipher_keys=...)` reads old files and `rekey()` rewrites them with metadata update; `verify_bundle` takes the same previous keys; CLI has `evidence verify --previous-key` and `evidence rekey` (`--store`/`--store-dsn` also updates persisted artifact records; without a store, legacy persisted records fail closed). Retention defaults by data class: raw 30 d (RoE overrides), redacted 90 d, meta 365 d | Metadata, reports and stores remain plaintext; encryption is opt-in; retention tooling is operator-driven (`scripts/retention_job.py`); no built-in scheduler or automatic deletion job; rotation is per-artifact, not transactional; native `cryptography` package is not installed in this environment, so native parity tests skip here (CI installs a pinned wheel to run them); pure-Python AEAD is not side-channel hardened |
| 20 | Log/telemetry secret leakage | Redaction before storage/display; telemetry attribute-key filter, value redaction, 512-char cap, no message content; provider errors sanitized | Third-party collectors may retain metadata according to their policy |
| 21 | XSS/HTML injection in console/viewer | React escaping only, no `dangerouslySetInnerHTML`; viewer escapes + CSP + token; console CSP | Console only partially browser-checked in this VM (see README); verify in your deployment |
| 22 | Audit/outbox divergence | Events, decisions and outbox rows are written transactionally in PostgreSQL; decisions and events immutable via triggers. Durable outbox consumers record receipts with bounded retry and stale-claim recovery; `EventBus.pump` lets every durable consumer process an item before failing it | SQLite fallback uses append-only events with a relay cursor; a poisoned FAILED receipt still blocks relay head-of-line until `retry()` or an operator clears it (no shipped service calls `subscribe_durable` yet) |
| 23 | Planner/fact state mints scope, approvals or findings; stale worker commits state | Planner, `GoalStore`, `FactStore` and `Frontier` are advisory state only; every action stays on `ActionBroker.execute` + `policy.evaluate_action`; fact completion requires evidence links that exist in the same tenant/engagement and matching goal/intent; claims/lease/fence updates run in a store-level atomic transaction (`BEGIN IMMEDIATE`), stale fence tokens are rejected, and `intent_executions` records prevent duplicate handler side effects on reclaim (ADR-0014) | Planner/fact documents remain trusted-store data; PostgreSQL planner tables (`0003_planner.sql`) were not executed here (CI-only); autonomous mode is opt-in and deterministic mode is the default |
| 24 | Embedding providers leak secrets or mix vectors across models/tenants | Memory redacts statements, sanitizes prompt context, records `embedding_version`/model/dimensions, fails closed with `EMBEDDING_VERSION_MISMATCH` on mixed vectors, requires explicit engagement scope unless cross-engagement recall is opted in, and supports tenant-scoped invalidation and explicit reindex; OpenAI/Ollama embedding providers go through the existing redacted provider HTTP pattern | Regex redaction is heuristic; live OpenAI/Ollama calls and `PgVectorMemoryStore` parity were not verified here (fakes/skips only); memory stays advisory and optional |
| 25 | Recording proxy forwards to out-of-scope hosts, leaks secrets or drops receipts | Loopback-only bind, `EgressGuard` check on every request and redirect, pinned resolved IP, `CONNECT` refused, bounded request/response bodies, redacted receipts to `EvidenceStore` + `proxy_receipts`, bounded in-memory receipt list, blocked-request audit failures surfaced; container entrypoint requires scope and durable store/evidence env vars and fails closed | It is a forward proxy, not a MITM/TLS interception proxy; container image and entrypoint were not built/run here; receipts sent to upstream may still contain secrets in raw evidence under the evidence boundary |
| 26 | Browser driver reaches out-of-scope origins or persists URL secrets | Default scan fails closed with `BROWSER_UNAVAILABLE` without a configured driver; session records store a redacted URL plus query hash; the draft driver in `deploy/docker/browser/` refuses cross-origin redirects, disables automatic Playwright redirect bypass, runs headless with live view disabled by default, and uses a pinned Playwright/Chromium install | Draft container image was not built or run against real Chromium here; no operator take-over or live view verification; session browser path remains an optional adapter |
| 27 | Reversible proof harnesses follow redirects or overstate impact | Harness script disables redirect following (out-of-scope redirect target is not contacted); unsupported classes fail closed with `PROOF_UNAVAILABLE`; under `aegis-proof-v2` all four harnesses are non-impact-capable (`xss_canary`/`reflected_canary`/`sql_canary` max `REPRODUCED`; `auth_diff` max `CORROBORATED`) and `record_proof()` rejects impact claims from them; strong R3 approvals and two-actor gating unchanged; `reflected_canary` is documented as in-band reflection, not out-of-band callback | Harness classes cover auth-diff/IDOR and canary SQL/XSS reproduction/corroboration on loopback only; class-specific browser execution and ownership-asserted IDOR impact oracles are deferred to V3-04/V3-06; real external OOB callbacks are not provided in this wave |
| 28 | Manifest tool wrappers run wrong binary/version or arbitrary argv | Strict argv builders (no shell), fixed option enums/ranges, opt-in registry, sandboxed execution with loopback/no network, runtime version probe failing closed with `TOOL_VERSION_MISMATCH` when the binary mismatches the pinned version, missing binary fails closed with `TOOL_UNAVAILABLE` | Nuclei, sqlmap, Semgrep and nmap binaries are not installed here; argv/version gating tested with mocks only, real tool behavior and output parsing unverified |
| 29 | Wave 3 migration/deployment drift | `migrations/0003_planner.sql` is additive and idempotent; control-plane image copies all migrations; `deploy/README.md` lists the draft proxy/browser images and repo-root build commands; docs record unverified labels and caps | Live PostgreSQL/pgvector, Docker builds, Compose/kind wiring for the draft images and CI runs were not executed in this VM |
| 30 | Proof plugin overstates impact, skips cleanup or accepts tampered evidence | `aegis/proof_harnesses.py` declares per-class plugin contracts (preconditions, setup, control, exploit, cleanup, evidence, `max_proof_level`, `impact_capable`) under `aegis-proof-v2` and includes `contract_version`, `max_proof_level`, `impact_capable`, `control_result`, `impact_result`, `cleanup` and `artifact_hashes` in verification; `FindingService.record_proof()` rejects missing/tampered contracts, weak-oracle impact claims, `aegis-proof-v1`/unknown versions, missing cleanup, wrong rule/asset/finding or fewer than two actors/actions; unsupported classes fail closed with `PROOF_UNAVAILABLE` | Harness classes remain loopback-only and bounded; only `proof.lab_demo` currently reaches `IMPACT_DEMONSTRATED`; browser/IDOR impact oracles are deferred to V3-04/V3-06; no external OOB callback harness |
| 31 | Regression test passes before the patch or fix is stated without behavioral change | Generated remediation regression tests run on the clean unpatched worktree first and must fail; a test that passes early rejects with `REGRESSION_TEST_PASSED_ON_ORIGINAL`; unsupported rules reject and never reach `FIX_READY` | Deterministic fixers cover only narrow rule classes; live GitHub PR idempotency tested against loopback fake only |
| 32 | Token leaks through URL logs, anonymous metrics, MFA replay or cross-tenant reads | Browser SSE uses single-use short-lived tickets; `?token=` is rejected (`401 TOKEN_IN_QUERY_FORBIDDEN`); `/metrics` requires admin auth or `AEGIS_METRICS_TOKEN`; TOTP MFA uses single-use short-lived challenges and replay-protected steps; REST/SSE/GraphQL and Python memory/graph tests cover cross-tenant denials | SSE tickets and MFA challenges live in control-plane process memory (single-replica assumption); OIDC/SAML federation is not implemented; live PostgreSQL MFA migration/test and live TLS are unverified here |
| 33 | Retention or key-rotation tooling deletes wrong data, leaks keys or follows unsafe paths | `scripts/retention_job.py` is dry-run by default, requires `--apply --yes`, uses data-class defaults and verified RoE raw override, keeps shared blobs until the newest reference expires, refuses symlinks/traversal/out-of-root paths; `scripts/rotate_keys.py` wraps `EvidenceStore.rekey`, refuses bad key permissions and never prints key bytes | Deletion is permanent and unscheduled (operator cron required); live backup/restore/rotation drills were not run here; persisted metadata remains plaintext |
| 34 | Supply-chain/fuzz/chaos checks are green by fabrication or hide findings | Fuzz runner treats only documented fail-closed errors as expected and saves unhandled crashes for replay; secret scanner fails on findings/expired registry entries; CI defines race/coverage/fuzz/dependency/secret/image gates with pinned tools; local SQLite chaos and scale scripts record real command outputs in docs | GitHub Actions workflows, Trivy/pip-audit/govulncheck and Docker scans were not run here; local SQLite drills are not PostgreSQL/Docker/Kubernetes/remote-GitHub evidence |

## 3a. Scope entries: port, protocol and method

`ScopeMatcher` accepts these optional entries in the signed RoE `assets.include` /
`assets.exclude` lists (all optional; legacy entries behave as before):

- `host:port` or `[v6]:port` restricts that host to one port (scheme-agnostic).
- `*.domain:port` restricts a wildcard host to one port.
- `http://host[:port]` / `https://host[:port]` restricts scheme, host and port
  (default port 80/443 when omitted; `*.` wildcard hosts allowed).
- `method:GET` or `method:GET,HEAD` in include sets allowed HTTP methods for URL
  targets; in exclude it denies those methods. Tokens must be uppercase ASCII letters.

Enforcement: `ScopeMatcher.check_url` (also used by `EgressGuard.check_url`,
`EgressGuard.check_redirect` and `aegis.policy` for every URL parameter) checks scheme,
host, port and method. Tool handlers pass the effective HTTP method into the egress
checks. `EgressGuard.check_proxy_bind` requires a loopback bind address and re-checks
the target URL through the proxy. Invalid values in the new forms make URL checks fail
closed with `MALFORMED_TARGET` instead of being ignored. When no method entries exist,
tool defaults (GET/HEAD for `http.observe`) are unchanged. Resolved IP answers are still
all checked on every request (DNS change) and CIDR include lists still require every
answer inside them.

## 4. Trust assumptions and explicit not-claims

- The operator host, database, evidence directory and worker host are trusted. PostgreSQL is
  single-tenant in v1. Live PostgreSQL fencing/side-effect/receipt SQL is verified in CI
  (`tests.test_job_fence` in the postgres job) but was not executed in this VM.
- The default OS sandbox is namespace-based containment, not a VM. It shares the host
  kernel. Production enables seccomp by default and fails closed when seccomp, the
  selected rootless container backend or its image is unavailable; rootless Podman and
  gVisor `runsc` are selectable backends (`AEGIS_SANDBOX_BACKEND` + `AEGIS_SANDBOX_IMAGE`).
  Local Linux real-unshare adversarial tests pass; rootless Podman/gVisor real
  adversarial checks passed in CI run `53199565577` on `aa3e2e96` (not run in this VM).
  Host AppArmor/SELinux is a documented
  scope decision in `deploy/security/README.md`. Do not run hostile code without
  stronger isolation where the threat model requires it.
- Pure-Python Ed25519 and ChaCha20-Poly1305 are verified against RFC vectors but not
  constant-time. The optional native `cryptography` backend is selected only by trusted
  local code (`backend=` arguments), never by job payloads, model output or tool
  parameters; it was not installed in this environment, so native parity tests skip
  here (CI installs a pinned wheel and runs them). Use a vetted native library where
  side channels matter.
- R0/R1 parsing for `code.scan` and remediation runs in the bounded sandbox child;
  other R0/R1 tools remain in the trusted process by design.
- HMAC mode is shared-key integrity, not non-repudiation. Ed25519 is the default for new keys.
- Live cloud LLM providers, GitHub, Neo4j, Docker, Kubernetes and browser drivers were not
  exercised here; those integrations are tested against loopback fakes or structurally only.
- "Verified bundle" means the bundle matches its manifest (and signature with a trusted key)
  — not tamper-proof storage.
- Baseline suppression never turns an incomplete, denied or errored run into a pass: exit
  codes keep precedence (`1 > 3 > 4 > 7 > 6 > 2 > 0`).

## 5. Residual risks and planned work

| Item | Status / planned phase |
|---|---|
| Kernel-level containment (seccomp, AppArmor, gVisor/VM, per-run containers) | V4-03 makes seccomp default-on in production (`aegis-seccomp-v1`), wires selectable rootless Podman/gVisor backends with fail-closed startup preflight, adds local real-unshare adversarial tests and CI `sandbox-adversarial` jobs; rootless/gVisor/Docker/K8s live execution was not run in this VM, and host AppArmor/SELinux is a documented scope decision with owner and CI gate (`deploy/security/README.md`) |
| Native constant-time crypto library option | V2-04 adds optional lazy `cryptography` backend with versioned labels (`AEGIS2` default; `AEGIS1` legacy) and pure fallback; not installed/run in this environment; CI installs a pinned wheel to run parity tests; pure-Python remains the default on hosts without it |
| Multi-tenant hosting, external IdP/SAML, shared SSE-ticket store | V2-13 adds local TOTP MFA, short-lived single-use SSE tickets (in-memory, single-replica) and cross-tenant tests; OIDC/SAML federation and multi-customer hosting on one deployment still need a separate review |
| Job fencing tokens and side-effect idempotency | Implemented in V2-03 (`fence_token`, fenced writes, lost-lease stop, side-effect ledger, durable outbox receipts with retry/reclaim). Residual: a running action stops at its next lease check/write; live PostgreSQL execution is CI-only; external API idempotency is not guaranteed end to end |
| Real provider/GitHub/Neo4j/Docker/K8s verification and live browser driver | Requires the external services and a dedicated test environment (V2-06 adds CI jobs and Playwright E2E, not run in this VM) |
| Evaluation benchmark suite, chaos tests, backup/restore drills | V2-12 publishes one frozen local smoke result and result publisher (reference baselines/XBOW not run); V2-15 runs local SQLite chaos/backup-restore and scale drills; live PostgreSQL/Docker/Kubernetes/host drills remain recorded caps |
| Evidence retention/deletion jobs, encrypted metadata | V2-04 adds `rekey()`, CLI `evidence rekey`/`--previous-key`, and retention defaults; V2-13 adds operator-driven `scripts/retention_job.py` and `scripts/rotate_keys.py`; automatic scheduling and encrypted metadata stay open |
| Issue-tracker/chat notifications, webhooks | Not implemented (out of v1 scope) |
