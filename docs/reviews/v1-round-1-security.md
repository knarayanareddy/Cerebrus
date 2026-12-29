# v1.0 round 1 — Security Architecture review

Date: 2026-12-29. Reviewer: independent Security Architecture reviewer.
Scope: AEGIS v1.0 extension (`docs/ARCHITECTURE_V1.md`), review of new and changed code only.
Method: code reading plus targeted local probes (real `unshare` sandbox isolation probes, baseline
tamper probe). I did not rerun the full suite; the orchestrator reported 660 tests OK before this review.

## Rating and verdict

**Rating: 8/10. Verdict: FIX REQUIRED** — 1 High, 5 Medium, 4 Low findings. No Blocker found.
The v0.1 spine (gate, scope, egress, evidence hashing, independent verification) remains intact.
The new crypto, unshare sandbox, R2/R3 gating and Go auth/RBAC are generally sound. The items
below are concrete boundary gaps in the new code.

## Blocker

None.

## High

### H-1. RoE data-handling policy `external_model_content` is ignored by the model gateway
- Where: `aegis/gateway.py:99-134, 205-213`; `aegis/cli.py:1043-1055`; `aegis/specialists.py:165-260`.
  Repository-wide search finds no code that reads `RoE.external_model_content`.
- Impact: A signed RoE with `external_model_content: "none"` (or any value other than the default)
  still allows `aegis plan --llm` and any caller of `ModelGateway.complete` to send engagement
  content to a remote provider. Redaction runs by default, but redaction is pattern-based and
  does not make content safe for a provider the RoE forbids. This is an authorization/data-egress
  bypass of a signed policy field, not just a missing feature.
- Reasoning: verified by reading `gateway.py`/`cli.py` and grepping the tree for the field; not
  exercised against a live provider (no keys were used).
- Fix: pass the approved RoE (or an explicit `allow_external` decision from the RoE) into the
  gateway or specialist entry point. Fail closed in `complete()` when the RoE says
  `external_model_content != "redacted"` for external providers; allow local Ollama only when the
  RoE permits it (or make it explicit in the RoE). Add a test where RoE says `"none"` and no
  provider call is made.

## Medium

### M-1. Approval lookup in the broker is not tenant-filtered
- Where: `aegis/broker.py:240` (`self.store.list("approvals", engagement_id=action.engagement_id)`),
  `aegis/broker.py:167` (approval stored with `tenant_id`), `aegis/models.py` `Approval` has no
  tenant field.
- Impact: in a shared store (the new `PostgresStore`) two tenants can have the same
  `engagement_id`. An approval signed for tenant A with the same action hash and RoE revision is
  accepted for tenant B's action because the broker reads approvals by engagement only and the
  signature body has no tenant. The action's tenant is checked against its own RoE, so the
  confusion is only across tenants, not across scope.
- Reasoning: read `broker.py:230-250`; `Approval` lacks tenant_id, so the only tenant marker is the
  stored row's `tenant_id` column, which the broker never filters or checks.
- Fix: call `store.list("approvals", tenant_id=action.tenant_id, engagement_id=action.engagement_id)`
  and reject rows whose stored tenant differs; add `tenant_id` to the signed `Approval.body_dict()`
  in a documented contract change so the signature binds the tenant.

### M-2. `record_proof` can be satisfied with only one R3 proof action
- Where: `aegis/findings.py:723-735`.
- Impact: `record_proof` requires two distinct non-discovery action ids and only one artifact with
  `source.tool == "proof.lab_demo"`. `discovery_actions` excludes every action referenced by
  `verification_evidence_refs`, so an earlier verifier action (for example the Verifier's
  `code.scan` action from validation) can serve as the "second independent action". A caller can
  then reach `IMPACT_DEMONSTRATED` with one proof demo and no independent second proof demo,
  contradicting the docstring ("at least two distinct proof actions") and the intended two-key
  design.
- Reasoning: inspected the source; the normal `ProofRunner` path sends two proof artifacts, so
  this is a library trust-boundary gap rather than a break in the CLI path.
- Fix: require at least two distinct `proof.lab_demo` action ids (two artifacts with
  `source.tool == "proof.lab_demo"` from different actions), and require
  `verification_action_id` to equal one of those proof action ids. Add a negative test that passes
  one proof plus one `code.scan` artifact.

### M-3. Proof actions are not bound to a finding
- Where: `aegis/proof.py:97-108` (`_new_action` parameters: asset, url, rule_id, canary only),
  `aegis/proof.py:206-226` (`_proof_output_valid` checks rule/asset/canary only),
  `aegis/proof.py:229-330` (`execute` loads any two `proof.lab_demo` actions for the engagement
  with matching rule id).
- Impact: strong approvals and evidence for a proof on finding A (same asset and `rule_id`, e.g.
  two XSS findings in one repo) can be replayed to upgrade finding B. The signed action hash does
  not include the finding, so the approver never approved a proof for that specific finding.
- Fix: add `finding_id` (and ideally the finding's sink fingerprint) to `proof.lab_demo`
  parameters/schema so the policy-bound action hash covers it; verify it in `_proof_output_valid`
  and in `record_proof`; reject mismatches before executing any tool.

### M-4. Signed SARIF baseline signature is silently ignored by `run --baseline`
- Where: `aegis/cli.py:504` loads the baseline JSON; `aegis/runner.py:670-686` calls only
  `validate_baseline`; `aegis/baseline.py:109-120` implements `verify_baseline` but no run path
  calls it.
- Impact: an operator/CI flow that signs a baseline (for example with the operator key) gets no
  protection: modifying entries after signing still suppresses findings. I confirmed with a
  local probe that a signed baseline with edited entries passes `validate_baseline` (and
  therefore the run path), because the signature is never checked there.
- Fix: if a baseline contains `signature`, require `verify_baseline(baseline, key)` in
  `_cmd_run`/runner and fail closed (`EXIT_INVALID`) on mismatch; if no signature, keep the
  current explicit-operator-file behavior and document it. Add a tamper test through `run_scan`.

### M-5. Docker sandbox adapter grants host network and writable host source for `loopback`/`writable`
- Where: `aegis/sandbox.py:670` maps any `network != "none"` (including `"loopback"`) to
  `--network bridge`, and `aegis/sandbox.py:677` bind-mounts the original host `cwd` as `/work`
  when `writable=True` (no copy, so the original source changes).
- Impact: the unshare backend is strict (verified by probes below), but the optional Docker
  adapter has weaker semantics. If used for `browser.session` or `proof.lab_demo` with
  `network="loopback"`, the container gets bridge networking (external egress). If used with
  `writable=True`, arbitrary commands can modify the host source tree, unlike the namespace
  backend. Docker is not installed in this VM, so the adapter is untested by execution.
- Fix: either implement a loopback-only network mode (e.g. `none` with an internal sidecar or
  reject `loopback` for Docker with `SandboxUnavailable`), copy `cwd` into a temp directory for
  `writable=True` and mount the copy `:rw`, and add command-construction tests for both.

## Low

### L-1. Go API treats documents with empty tenant_id as visible to every tenant
- Where: `controlplane/internal/api/handlers.go:58, 71` (`d.TenantID != "" && p.TenantID != ""`
  guards before comparing).
- Impact: fail-open tenant check. Any document stored without a tenant (legacy rows, direct DB
  inserts, future writers that omit tenant_id) is readable by every tenant-scoped token. Current
  runner/broker writes normally set tenant_id, so exploitability depends on a missing/legacy row.
- Fix: for non-admin principals, require `d.TenantID == p.TenantID` (treat empty tenant as not
  matching unless the caller is admin), and add a test with an empty-tenant document.

### L-2. Run-control path does not validate `{id}` against `runIDRe`
- Where: `controlplane/internal/api/handlers.go:612-617`; `runOutDir` at
  `controlplane/internal/api/server.go:457-459`; validation exists only in `handleCreateRun`
  (`handlers.go:521`).
- Impact: the control file path is `filepath.Join(RunsDir, id, ".control.json")`. Today a path
  with `../` requires a matching `runs` document id in the database, so this is defense-in-depth
  rather than a direct traversal. Any future writer or admin data import with an odd run id
  becomes a file-write primitive for pause/cancel.
- Fix: apply `runIDRe.MatchString(id)` in `handleRunControl` (and `handleGetRun`) before using the
  id in a path; return 404 on mismatch. Add a test.

### L-3. `skill verify` without a trust key accepts a self-signed pack as `valid: true`
- Where: `aegis/skills.py:449-456` (trusted enforcement only when `trusted_keys` is not None);
  `aegis/cli.py:947-968` passes `None` when neither `--trust-key` nor `--trust-file` is given.
- Impact: the output includes `"trusted": false`, and skills cannot execute code or widen tool
  permissions, so impact is limited. But a pipeline that checks only exit 0 / `valid` can accept a
  pack signed by its own embedded key as if provenance were established.
- Fix: make `skill verify` without a trust anchor exit non-zero unless `--allow-untrusted` is
  explicitly passed (or report `valid: true, trusted: false` but exit 3), and document that trust
  requires a trusted publisher key.

### L-4. `proof.lab_demo` identifies the lab app by a text marker only; approval is not bound to source content
- Where: `aegis/tools_active.py:297-311` (`LAB_MARKER in text` in the first 200 KB), called from
  `_proof_lab_demo` at `tools_active.py:315-355`.
- Impact: an in-scope source tree containing the marker string runs as the "lab app" inside the
  sandbox. The sandbox restricts host network/filesystem (verified below), so this is not a host
  escape, but the approved action hash does not bind which code runs; source can change between
  approval and execution. If a stronger guarantee is intended, pin the known lab app hash or
  include a source digest in the R3 action parameters.
- Fix: compare the app file hash against a pinned lab-app hash (or add `source_digest` to the
  action), and document the lab-app requirement clearly.

## Notes (no code change required, but record in threat model/README)

- Sandbox probes I ran (real `unshare` backend in this VM): `probe_sandbox()` reports
  `unshare`, isolated=True; inside the sandbox `/workspace/.../docs/THREAT_MODEL.md` was not
  readable, a copy of the cwd was visible under `/work`, a host loopback TCP server was
  unreachable with `network="none"`, `/work` was read-only and the original cwd was unchanged,
  and `$HOME` was `/tmp`. This validates the intended isolation, not kernel-level containment.
- The unshare sandbox shares the host kernel and does not apply seccomp. User namespaces plus
  pivot_root are the containment; kernel exploits remain residual risk. Document this as the
  main residual risk of the "OS isolation" claim.
- Pure-Python Ed25519/ChaCha20-Poly1305 in `aegis/crypto.py` are correct against RFC vectors but
  not constant-time and not side-channel hardened; a native library remains preferable for
  high-assurance deployments. Already noted by the implementer.
- `aegis/roe.py` and `docs/THREAT_MODEL.md` still describe only HMAC-SHA256 and v0.1-only
  mitigations; update the threat model for Ed25519, encryption at rest, R2/R3, control plane,
  and the residual risks above.
- SSE accepts the session token in `?token=` for EventSource (`controlplane/internal/api/sse.go:18-24`).
  The access log records only the path, not the query, but reverse-proxy/browser history may
  capture query strings. Prefer short-lived stream tokens or the Authorization header when the
  client supports it. Low operational risk.
- `GET /metrics` is unauthenticated (`controlplane/internal/api/server.go:131`); it exposes
  aggregate counts only, no secrets. Acceptable for a loopback-local control plane; protect it if
  the listener is exposed.
- Broker `create_approval` checks the RoE signature (`aegis/broker.py:133-136`) but not
  `roe.status == "APPROVED"`; the admission gate still denies execution for a revoked RoE, so this
  only creates unusable approval rows. Consider requiring APPROVED at signing time too.
- Sandbox output truncation marker can be omitted for multibyte UTF-8 output because the marker
  check compares decoded character length to a byte cap (`aegis/sandbox.py:180-190`); the
  `truncated` flag is still set. Cosmetic.
- Positive observations: R3 default-deny/R4 handling, strong-approval consumption via atomic
  `consume_approval`, Ed25519 canonical point/S checks, AEAD tamper tests, evidence bundle
  signature scheme checks, remediation worktree 0700/0600 copies and path checks, forge
  draft-only flow with no merge endpoints, MCP server routing every `tools/call` through the
  broker with a clean environment for MCP clients, Go scrypt/session hashing/RBAC route
  wrapping, and the console's lack of `dangerouslySetInnerHTML`/token-in-localStorage looked
  correct in my review.
