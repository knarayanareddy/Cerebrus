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
| 1 | Scope escape via URL/repo | Policy + egress guard + pre-flight; host/CIDR/repo only | No port scope; DNS changes beyond per-request resolution |
| 2 | URL parser confusion | Strict canonical parser (`scope.py`) | None known in tested forms |
| 3 | DNS rebinding / mixed answers | Full answer-set checks, pinned IP, redirect re-checks | No sidecar re-check during connection |
| 4 | R2/R3 action without approval or with weak R3 approval | R2 requires matching signed approval; R3 requires `strong`; approvals bind tenant, engagement, action hash, RoE revision and strength; single-use; atomic conditional update on PostgreSQL | Shared key if operator chooses HMAC; no external IdP/MFA |
| 5 | Proof upgrade without real impact | `record_proof` re-reads both `proof.lab_demo` artifacts in trusted code: two distinct actions and actors, `impact_demonstrated: true`, `cleanup: sandbox_destroyed`, matching rule/asset/finding, independent of discovery | Lab fixture only; pinned hash must be updated when the lab changes |
| 6 | Proof approval replay across findings | `proof.lab_demo` params include `finding_id` and pinned `source_sha256`, so the signed action hash binds the finding and source | Other tools' actions bind target, not semantic intent |
| 7 | Sandbox escape / host read / network egress | User+mount+PID+net+IPC+UTS namespaces, pivot_root/chroot with minimal runtime dirs, read-only work copy, loopback-only when requested, rlimits, timeout kill, scratch cleanup; fail closed if unavailable | Shares host kernel; no seccomp/AppArmor; kernel exploits possible; Docker adapter weaker semantics documented and rejects loopback/writable host mounts |
| 8 | R3 proof tool on non-lab code | Loopback-only host, lab marker `AegisVulnLab/0.1`, SHA-256 pinned to `LAB_APP_SHA256` | Requires maintaining the pinned hash |
| 9 | Remediation edits unrelated code, adds dependencies or secrets | Fresh worktree copy; exact narrow fixers for four rules; max files/lines; changed-file allowlist; no new dependency lines; secret scan and rule re-scan; generated regression test and project tests in sandbox | Deterministic fixers cover only narrow patterns; unsupported rules rejected; no LLM-driven rewrite is auto-applied |
| 10 | Draft PR merged or protected branch modified | Forge never calls merge/deploy/review/protection; head branch is prefixed `aegis/fix-` and differs from base; `draft: true` verified; local forge never pushes; token never logged | Token permissions are the GitHub identity's permissions; use a narrowly scoped bot token |
| 11 | Forged retest / FIXED without change | `FindingService._check_fixed` validates the retest wrapper or legacy run: COMPLETED, distinct engagement/tenant/run, explicit comparison booleans, discovery/retest digests, changed source digest, fresh valid evidence from new actions | Retest supports file/rule findings; other findings go to CANNOT_CONFIRM |
| 12 | RoE data policy bypass through LLM | Gateway enforces `external_model_content`: `redacted` (mandatory redaction), `none` (no external providers; local allowed, redacted), anything else (deny all); specialists bind the policy | Pattern redaction is not perfect; do not send secrets to providers |
| 13 | Prompt injection from repo/target content into LLM | Built-in agents never call models; specialist input is fenced; JSON/size/depth checks; output untrusted and not persisted as authoritative state | Output can still be wrong; operator must review suggestions |
| 14 | Cross-tenant approval/evidence/memory leak | Approvals list no longer used; broker filters by tenant + engagement; memory SQL/tenant filters; Go non-admin exact tenant match (empty tenant admin-only); evidence tenant checks | Single-tenant deployment in v1; multi-tenant hosting needs review |
| 15 | Unauthorized control-plane action | Scrypt hashes, hashed tokens, login rate limit, RBAC on every `/api/v1` route, 401/403 defaults, JSON body limits, security headers, request IDs, redacted logs; token scopes can only reduce a role, and `tenant:<id>` token scopes are **admin-only** (non-admins cannot mint cross-tenant tokens) | Single-tenant; no MFA; SSE `?token=` may appear in access logs; protect `/metrics` |
| 16 | Job queue poisoning / stuck jobs | Worker validates payloads and re-verifies RoE; leases with heartbeat, reclaim with max attempts, retry endpoint; stale `from_status` rejection; approval signing stays in worker | A late-finishing worker can overwrite a reclaimed attempt (no fencing token); documented |
| 17 | Tampered baseline suppresses real findings | Only `FALSE_POSITIVE`/`ACCEPTED_RISK` with trusted dedup keys; no title matching; signed baseline verified on run (invalid -> exit 5); unsigned baseline must be supplied explicitly | Unsigned baselines rely on CI file control |
| 18 | Malicious skill pack / MCP server | Skill: Ed25519 signature, trust anchor required by CLI, file hashes, symlink/path checks, no code imported, tool intersection, R4 rejected. MCP server: allowlist + broker; client: untrusted server, size/time limits, redaction, R3 adapter | Users can pass `--allow-untrusted` deliberately; external MCP tools are inherently high risk |
| 19 | Evidence confidentiality at rest | Opt-in ChaCha20-Poly1305 (magic `AEGIS1`) with key derived from operator key via HKDF; AAD binds raw vs redacted stream; tamper/wrong key fails | Metadata, reports and stores remain plaintext; opt-in only; no rotation; pure-Python AEAD not side-channel hardened |
| 20 | Log/telemetry secret leakage | Redaction before storage/display; telemetry attribute-key filter, value redaction, 512-char cap, no message content; provider errors sanitized | Third-party collectors may retain metadata according to their policy |
| 21 | XSS/HTML injection in console/viewer | React escaping only, no `dangerouslySetInnerHTML`; viewer escapes + CSP + token; console CSP | Console only partially browser-checked in this VM (see README); verify in your deployment |
| 22 | Audit/outbox divergence | Events, decisions and outbox rows are written transactionally in PostgreSQL; decisions and events immutable via triggers | SQLite fallback uses append-only events with a relay cursor |

## 4. Trust assumptions and explicit not-claims

- The operator host, database, evidence directory and worker host are trusted. PostgreSQL is
  single-tenant in v1.
- The OS sandbox is namespace-based containment, not a VM. It shares the host kernel and has
  no seccomp. Do not run hostile code without stronger isolation.
- Pure-Python Ed25519 and ChaCha20-Poly1305 are verified against RFC vectors but not
  constant-time. Use a vetted native library where side channels matter.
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
| Kernel-level containment (seccomp, AppArmor, gVisor/VM, per-run containers) | Phase 11 hardening; Docker adapter exists but not run here |
| Native constant-time crypto library option | Future ADR; pure-Python code is the tested default |
| Multi-tenant hosting, external IdP/MFA, short-lived SSE stream tokens | Needs review before multi-customer deployment |
| Job fencing tokens, exactly-once side effects | Documented limitation; leases/reclaim/retry implemented |
| Real provider/GitHub/Neo4j/Docker/K8s verification and live browser driver | Requires the external services and a dedicated test environment |
| Evaluation benchmark suite, chaos tests, backup/restore drills | Phase 10/11 |
| Evidence key rotation, retention/deletion jobs, encrypted metadata | Phase 04/11 |
| Issue-tracker/chat notifications, webhooks | Not implemented (out of v1 scope) |
