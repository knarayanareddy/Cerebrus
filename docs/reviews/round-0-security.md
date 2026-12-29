# Round 0 — Security Architecture Review of the AEGIS v0.1 plan

Reviewer: Security Architecture Reviewer (original expert panel)
Scope: `docs/ARCHITECTURE_MVP.md`, `aegis/models.py`, requirements in `roadmap-app/src/data.ts` (layers, risk tiers R0–R4, phases 00–05)
Status: plan review, before implementation

## 1. Overall verdict

The plan picks the right order for the brief: signed RoE first, one deterministic gate, evidence before severity, single agent before swarm, R0/R1 tools only. The trust boundaries are named and the fail-closed rule is stated. It is **not yet safe enough to implement as written**: several concrete bypass paths are open in the contract (approval authenticity, URL/host canonicalization, symlink escape in `source.read`, redirects, wildcard/repo scope matching, viewer and report injection, unvalidated RoE numbers). Two limits of this Python MVP (no OS sandbox, symmetric signing key) are acceptable only if they are written down as known limitations and enforced by the single-path broker design. Fix the blocker and high items in the contract before or during implementation; the rest can be fixed in the first implementation round.

## 2. Findings

### Blockers

**S1 — Approvals are unauthenticated database rows (blocker).**
`Approval` is a plain dataclass stored in the same SQLite store the process can write. Anyone or anything that can write the store can insert an approval with `strength="strong"` and pass R2/R3. The RoE has a signature; approvals do not.
Required change: `--key` (operator key) signs approvals. `ActionBroker.create_approval` must only accept a signed approval envelope: `signature = HMAC-SHA256(key, canonical_json({approval_id, engagement_id, action_hash, roe_revision, approved_by, strength, created_at, expires_at}))` (key id in envelope). Add `signature` field to `Approval` in `aegis/models.py` (orchestrator owns this file; reviewer requests the change). `broker.execute` must verify the approval signature before use and treat missing/bad signature as `APPROVAL_INVALID`; `evaluate_action` receives only verified approvals. Add `approve` CLI command that signs one exact action hash.

**S2 — `http.observe` redirect handling is not pinned (blocker).**
The contract says "on redirects (max 3) re-checks with check_redirect", but Python `urllib` follows redirects automatically before the caller sees the response. A redirect to `169.254.169.254`, to an excluded host, or a scheme downgrade would be followed.
Required change: use `http.client` (or an opener with redirects disabled) and follow redirects manually. For each hop: `urljoin(current, location)`, `egress.check_redirect(current, next)`, and only then connect. Deny on any hop failure and record the hop. Never send the original `Host` header to the new target. Reject `Location` that is not http/https.

**S3 — DNS/IP checks must cover every resolved IP, not the first one (blocker).**
`pinned_ip = first allowed IP` lets a host with mixed answers (`127.0.0.1` and an excluded address) pass if the allowed record comes first. The check must fail closed on the full answer set.
Required change: `EgressGuard.check_url` denies (`RESOLVED_IP_EXCLUDED` / `PROHIBITED_TARGET`) if **any** resolved address is forbidden, in an excluded CIDR, or (when include has CIDRs) outside all included CIDRs. Connect only to the chosen pinned IP. Re-check literal IP authority at dial time.

**S4 — Symlink and path escape in `source.read` / `source.list` / `code.scan` (blocker).**
`validate_relative_path` checks the string only. A symlink inside the lab repo (`app.py -> /etc/passwd`, or a directory symlink) passes lexical validation and reads outside the operator-granted root.
Required change: resolve `Path(root, path).resolve()` and require `resolved.is_relative_to(Path(root).resolve())`; refuse symlinks whose target leaves the root; for `source.list`, do not follow directory symlinks (skip or verify containment) and cap depth/entries; `code.scan` reuses the same reader. `asset_roots` values must be absolute operator paths, never derived from action parameters. Unknown parameters must be rejected (`MALFORMED_ACTION`), not ignored — a tool that ignores a parameter makes approval hashes misleading.

### High

**S5 — URL/host canonicalization for scope and action hash (high).**
Required rules, all tested:
- Reject URLs with userinfo (`http://allowed@evil/`), backslashes, whitespace/control chars, or non-http(s) schemes. Reject empty host.
- Lowercase scheme and host; strip one trailing dot from hostname; IDN: reject non-ASCII hostnames in v0.1 (`MALFORMED_TARGET`). Reject IPv6 zone IDs (`%25eth0`).
- Parse IP literals with `ipaddress.ip_address`, not string compare. Handle decimal/octal/hex/abbreviated IPv4 (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`) and IPv6-mapped IPv4 (`::ffff:169.254.169.254`) by un-mapping before scope and forbidden-IP checks. `is_forbidden_ip` must also cover `fe80::/10`, `255.255.255.255`, multicast `224.0.0.0/4`, `ff00::/8`.
- Wildcard `*.example.com` matches subdomains of any depth, not the apex, not `evil-example.com`; wildcards do not apply to CIDRs. Repo wildcard `repo:org/*` matches only after `repo:org/`.
- Exclusions win over includes, for hostnames, repo names, CIDRs **and** resolved IPs. Empty include list denies everything.
- `normalize_action` for the approval hash: lowercase scheme/host, drop default port **only for the matching scheme** (80 for http, 443 for https), keep path and query case and order, normalize empty path to `/`, uppercase method, keep every parameter key (unknown parameters rejected by tools). Hash must never include `id`, actor, timestamps or `agent_risk_hint`.

**S6 — Policy decision precedence and invalid RoE data (high).**
Define precedence explicitly: **any DENY code → DENY; else any unmet approval → REQUIRE_APPROVAL; else ALLOW.** Validate RoE numeric/type fields at evaluation: negative or zero request caps, NaN/inf or negative cost, unparseable window, unknown `maximum_risk` value, non-list includes → fail closed with `ROE_NOT_APPROVED` or `MALFORMED_ACTION` (pick one stable code and document it). `starts_at < ends_at` required. `now == ends_at` is outside the window. Kill switch check is first and cannot be overridden by an approval.

**S7 — `http.observe` HTTPS with a pinned IP (high).**
Connecting to a pinned IP with stdlib TLS breaks SNI/certificate validation if done naively (`HTTPSConnection(ip)` verifies against the IP). Required: set `server_hostname` to the original hostname, keep `CERT_REQUIRED` and hostname checking on, never `verify=False`; fail closed on TLS error. Do not silently fall back to the unpinned hostname. Document that HTTP/2 is out of scope.

**S8 — Untrusted target output into viewer and reports (high).**
Headers, body text and code snippets are attacker-controlled. `aegis view` serving raw values into HTML enables XSS; the loopback token ends up in browser history; a malicious page can reach the viewer through DNS rebinding.
Required: bind `127.0.0.1` only; reject requests whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>`; compare token in constant time; `html.escape` every dynamic value, send `Content-Security-Policy: default-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`; never serve files from request paths. `report.md` must escape untrusted snippets (wrap in code fences with a fence longer than any run of backticks in the content, strip control characters). `findings.json`/SARIF contain untrusted text as JSON strings only.

**S9 — Secrets leaking through non-evidence channels (high).**
Raw evidence is allowed, but secrets must not reach descriptions, observations, logs, reports, or `Set-Cookie` headers in evidence.
Required: `code.scan` and agents build descriptions/snippets from redacted text; `http.observe` redacts `Set-Cookie` values (keep cookie name and flags) and `Authorization` before evidence output; the broker stores evidence via `EvidenceStore.put` with `redact=True`; reports read only the redacted files; redaction runs before truncation, and the truncation marker cannot split a secret match that was already redacted. Add JSON-encoded patterns (`"password": "..."`, `\"` escapes) to `redact_text`. Tests must assert the real key value from the lab app never appears in `evidence-bundle/redacted`, `report.md`, `findings.json`, `findings.sarif`, or SQLite `observations`/`findings`.

**S10 — Evidence bundle and manifest authentication (high, can be bounded).**
`verify_bundle` proves internal consistency only; an attacker can edit an artifact, recompute hashes and rewrite `manifest.json`. Same for `run-manifest.json`.
Required: include `roe_hash`, `run_id` and `engagement_id` in the bundle manifest; sign the bundle manifest (`hmac-sha256` with operator key) or state clearly in the report and docs that "valid bundle = untampered relative to its manifest; authenticity requires the signed run manifest". If signing is added, `verify_bundle` takes an optional key and returns `signature_valid`; CLI `evidence verify` accepts `--key`. Do not claim "tamper-proof" anywhere.

**S11 — Symmetric signing key and key handling (high, bounded).**
HMAC-SHA256 means verifier and signer share a secret. In v0.1 the runner process verifies RoE with the same key file it could use to sign. This is acceptable only as a documented v0.1 risk: ADR must name Ed25519/asymmetric RoE signatures as the next step, and the key file must be mode 0600, excluded from evidence, reports, logs, and the repo; the key is never accepted from an environment variable inside the agent runtime or from action parameters. `verify_roe` must use `hmac.compare_digest`, reject non-`APPROVED` status at the policy gate, and reject `signature` values that are not `hmac-sha256:<64 hex>`.

### Medium

**S12 — Rate-limit key must use canonical host/IP (medium).**
`host_request_times` keyed by the raw host string can be split to bypass the per-host limit (`LOCALHOST`, `localhost.`, `127.1`, `127.0.0.1`). Key by the canonical pinned IP (or canonical host). Prune timestamps older than 60 s on every check to bound memory. Count attempts (including failed tool runs) against the budget; record them before the handler runs.

**S13 — `source.list` filtering (medium).**
Excluded directories must be matched on path components, not substrings (`node_modules` vs `my_node_modules`). Skip symlinks. Cap entries and depth. Return paths relative to the root with `/` separators.

**S14 — Kill switch is in-memory only (medium).**
For v0.1, document that the kill switch blocks new actions in the running process and is not a cross-process control. There must be no tool that can set it. Test: valid approval + kill switch on → DENY `KILL_SWITCH_ACTIVE`; a pending approval cannot re-enable actions.

**S15 — Run artifact and store permissions (medium).**
Files under `out_dir` (raw evidence, DB, reports) must be created with owner-only permissions where the OS allows (`0o700` dirs, `0o600` files). The DB is a trusted boundary in v0.1 — state that plainly.

**S16 — Port scope is not expressible (medium, deferrable).**
Scope matches host/CIDR/repo only; an approval to `127.0.0.1` covers all ports on loopback. Acceptable for a lab-only v0.1 if documented in the charter and threat model as "host scope, not port scope" and listed for phase 02 hardening.

### Low

**S17 — Approval edge cases:** expired exactly at `now` → inactive; consumed approval cannot be reused; approval for `roe_revision` 1 is useless after revision 2; R3 without strong approval returns `R3_APPROVAL_REQUIRED` + `R3_REQUIRES_STRONG_APPROVAL`.

**S18 — Tool manifest drift:** `http.observe` must refuse a request body (no POST/PUT/PATCH/DELETE), cap `max_bytes` to 65536, timeout 10 s, and cap response headers count/size.

**S19 — Redaction of URL credentials** must run before any evidence write and on `source` metadata too.

**S20 — `evidence verify` CLI** must exit non-zero on any missing file, hash mismatch, or malformed manifest; path entries in `files` must be relative and must not contain `..` (bundle zip-slip style).

## 3. Required test cases (security conformance)

Scope/URL: `http://allowed.test@evil.test/`, `http://evil.test\@allowed.test/`, `http://[::1]:8080/` with include `::1`, `http://2130706433/` and `http://0x7f.1/` against include `127.0.0.0/8` + exclude `127.0.0.1`, `http://169.254.169.254/latest/meta-data/`, `http://[::ffff:169.254.169.254]/`, `http://localhost./`, `LOCALHOST`, `http://app.test.internal:80/` vs `:8080`, `*.example.com` vs `example.com` and `evil-example.com`, repo wildcard boundary, excluded host inside included CIDR, two-answer DNS resolver with one excluded IP, trailing-dot host, non-ASCII host.

Redirect/DNS: local server that 302s to `http://169.254.169.254/`; 302 to excluded host; 302 to `file:///etc/passwd`; relative redirect; 4-hop redirect chain; redirect when target host resolves to excluded IP. Assert the forbidden host receives zero requests.

Path/symlink: `../`, `/etc/passwd`, `a/../../b`, backslash paths, symlinked file and symlinked directory pointing outside the lab root, unknown extra parameter on `source.read`/`http.observe`.

Policy: DENY beats approval; kill switch beats approval; approval hash mismatch when URL path/query/port/method changes; approval from another engagement or old RoE revision; expired/consumed approval; R3 weak vs strong; RoE DRAFT, REVOKED, wrong key, tampered field (change `assets.include` after signing); negative/zero budget; invalid `maximum_risk`; out-of-window before/after; tool not in `allowed_tools`; unknown tool; R4 manifest tier; `agent_risk_hint="R0"` on an R2 tool still requires approval; policy internal exception → DENY `POLICY_ERROR`.

Secrets/injection: lab secret value never appears in redacted evidence, reports, SARIF, observations, findings; `Set-Cookie: session=SECRET; HttpOnly` hides value; target page containing `<script>alert(1)</script>` is escaped in viewer and does not execute; viewer without/with wrong token → 403; viewer with wrong `Host` header → 403; report with triple backticks in snippet still valid Markdown.

Evidence: modify one byte in a redacted file → `verify_bundle` invalid; delete a file → invalid; `files` entry with `../` → invalid; oversized evidence rejected.

## 4. Acceptable deferrals (must be documented in THREAT_MODEL.md and README)

- OS-level worker isolation, seccomp/AppArmor, network namespaces, and a real egress sidecar (brief phase 03). v0.1 runs in one process and relies on the broker + deterministic built-in agents + no LLM tool loop. State: "v0.1 is not a sandbox for hostile code."
- Asymmetric RoE signing and an external approver identity system; SSO/MFA for approvals.
- Approved-UI service, token revocation lists, authenticated multi-user API.
- Browser, terminal, Python sessions, MCP tools, child-agent spawning, post-exploitation capability packs (all out of v0.1 scope).
- Port-level scope rules, rate-limit persistence across processes, tamper-proof WORM evidence storage.
- Prompt-injection controls for LLM agents (no built-in agent calls the model gateway in v0.1; enabling it requires a fresh threat-model review and broker-only tools).

## 5. What is right in the plan (keep it)

Signed RoE projection with revision invalidation; single gate with stable reason codes and `POLICY_ERROR` fail-closed; approval hash binding; R4 deny-by-default; evidence-before-severity with independent verifier and fresh-retest rule; pre-flight scope check giving zero target traffic; fail-closed unknown tool; redacted-for-model vs sealed-raw evidence split; no default offensive capabilities.
