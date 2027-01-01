# V3 Wave 2 — Round 1 Security Architecture Review

Date: 2026-12-31. Scope: uncommitted V3 Wave 2 diff on branch
`freebuff/186f5358ba4d2835c4843a04` over `9e82b147` (items V3-03, V3-04, V3-05,
V3-06 per `docs/ROADMAP_V3.md`). Reviewer did not implement this wave.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Trust boundaries and policy gating | 7/10 | Harnesses stay behind R3 + strong approvals + loopback/scope egress; `record_proof` still requires two actions/actors and verified evidence. |
| Proof semantics (`proof.harness` impact) | 5/10 | Two new impact-capable oracles are now accepted by `record_proof`, but their oracle evidence does not convincingly bind the claimed impact (findings S2-1, S2-2). |
| Crypto defaults | 7/10 | Production mode fails closed for pure signing/AEAD/verify; native `cryptography` path and image builds are unverified here (S2-8 note). |
| Sandbox / runtime isolation | 7/10 | Production mode forces seccomp and forbids insecure fallback; Linux seccomp ptrace/mount block is tested here. Rootless/gVisor and CI containers unverified. |
| Proxy / egress / TLS MITM | 7/10 | Re-checks pinned-IP egress, scope, Host/authority and redirects on every inner request; out-of-scope CONNECT denied. Positive TLS path unverified (no `cryptography`); minor tunnel hardening notes. |
| Sessions and auth hand-off | 5/10 | Handoff stores only digests and single-use token, but persistent env is stored unredacted, takeover event failures are swallowed, and token/takeover state are advisory. |
| Tool parsers / static analysis | 6/10 | Findings remain `OBSERVED`, failures mark coverage incomplete; sqlmap URL fields bypass redaction; nmap parser can raise on untrusted input. |
| Secrets and redaction | 5/10 | Redaction gaps S2-3 and S2-4 allow command/tool output secrets into session records and parsed findings. |
| Test coverage of security properties | 7/10 | Focused 146 tests OK (1 skipped); missing false-proof tests for the new impact-oracle evidence. |

## 2. Findings

### S2-1 — High — IDOR impact oracle not bound to one service/object/identity context

- **Evidence:** `aegis/proof_harnesses.py:849-862` sends requests to three
  independently supplied loopback URLs (`control_url`, `probe_url`,
  `private_url`) and sets `own_ok`, `cross_ok`, `controls_ok` only from the
  status codes and the JSON `owner` field. `_checked_loopback`
  (`aegis/proof_harnesses.py:972-981`) checks only loopback host and engagement
  egress scope; nothing requires the three URLs to share scheme/host/port or
  refer to the same object. `validate_oracle_evidence`
  (`aegis/proof_harnesses.py:447-483`) checks the seven reported fields but
  cannot detect unrelated endpoints, and `source_sha256` is optional
  (`aegis/proof_harnesses.py:1018-1020`). The plugin contract claims "on the
  pinned loopback lab only" (`aegis/proof_harnesses.py:291`) but no lab hash pin
  is required or checked, unlike `proof.lab_demo`.
  `aegis/findings.py:855` accepts any `proof.harness` plugin with
  `impact_capable=True` and `IMPACT_DEMONSTRATED`, so this oracle can now record
  `IMPACT_DEMONSTRATED` in the trusted layer.
- **Why it matters:** An action can assemble unrelated loopback endpoints (for
  example, one returning `{"owner":"alice"}` for the requester and another
  returning `{"owner":"bob"}`) and obtain verified `IMPACT_DEMONSTRATED` proof
  without a real cross-user ownership defect. This weakens the core
  evidence-before-severity invariant and the V3-01/V3-06 acceptance criteria.
- **Required fix:** For impact-capable harnesses require and verify a pinned
  loopback fixture hash (`source_sha256` must equal the trusted pinned constant
  and match the asset lab hash), require `url`, `control_url` and `private_url`
  to share the same origin (scheme/host/port), and include an `object_id` in the
  request/response assertions so own-object, cross-object, equal-privilege and
  unauthenticated checks all address the same resource; validate `object_id`
  equality and the owner/requester/equal-privilege principal checks in
  `validate_oracle_evidence` and the observable digest. Add false-proof tests
  using unrelated endpoints, mismatched origins/ports, mismatched object ids and
  an unpinned fixture.
- **Acceptance check:** Crafted unlinked endpoints, mismatched origin/port, or
  unpinned loopback targets cannot produce `IMPACT_DEMONSTRATED`; the valid
  two-action lab pair still verifies.

### S2-2 — High — SSRF impact oracle accepts pre-seeded or unlinked callback evidence

- **Evidence:** `aegis/proof_harnesses.py:889-908` performs the target fetch
  first and only then reads `hits_before` from `events_url`; it accepts
  `hits_before >= 1` and `hits_after == hits_before` with a hardcoded negative
  URL (`aegis/proof_harnesses.py:894-901`). `validate_oracle_evidence`
  (`aegis/proof_harnesses.py:484-496`) verifies only `callback_hits >= 1`,
  `negative_fetch_status == 400` and unchanged hits. `callback_url` and
  `events_url` are checked only as loopback/in-scope URLs independently
  (`aegis/proof_harnesses.py:1006-1011`); they need not belong to the same
  fixture, and `events_url` may be any loopback service returning
  `{"hits": 1}`. A caller-supplied `canary` is accepted
  (`aegis/proof_harnesses.py:1013-1018`, regex 8-32 chars), so a previously
  recorded token can be reused.
- **Why it matters:** `IMPACT_DEMONSTRATED` can be recorded for SSRF without
  proving that the target made the callback: a pre-seeded counter or a separate
  loopback "events" endpoint passes the oracle. The observable hash proves
  self-consistency of the payload, not that the callback was caused by the
  server-side fetch.
- **Required fix:** Query the callback ledger before the fetch and require a
  zero baseline for a freshly generated nonce (do not accept caller-supplied
  canaries for impact harnesses, or require an unused token); require
  `hits_after_fetch == hits_before + 1`, then run the negative control and
  require `hits_after_negative == hits_after_fetch`; bind `callback_url` and
  `events_url` to the same pinned lab origin and pinned fixture hash; include
  the baseline/after counts and callback URL in the validated oracle evidence
  and digest. Add forged-evidence tests for pre-seeded hits and a separate
  loopback events service.
- **Acceptance check:** Pre-seeded callback events or an unrelated loopback
  events endpoint cannot reach `IMPACT_DEMONSTRATED`; the pinned lab positive
  path still verifies.

### S2-3 — Medium — Persistent session env values persisted and returned without redaction

- **Evidence:** `aegis/sessions.py:436-469` parses `ENV_MARKER` lines from raw
  sandbox stdout into `new_env` without calling `redact_text` or bounding value
  length, then stores `doc["env"] = new_env` via `_put_doc`
  (`aegis/sessions.py:105-115`). `history()` returns `dict(doc.get("env"))`
  (`aegis/sessions.py:878-881`). Only stdout/stderr/chunk text is redacted;
  a command can `export PATH=$PATH:<secret>` or print a spoofed
  `__AEGIS_ENV__:USER=<secret>` marker (lines are parsed before redaction) and
  the secret persists in the session record and history unredacted.
- **Why it matters:** Violates the no-secrets rule for stored session state,
  reports and model/receipt paths, including via spoofed output markers emitted
  by untrusted code.
- **Required fix:** Redact and length-cap every persisted env value with
  `redact_text` before storing or returning; do not accept marker lines emitted
  by the command itself (for example, emit the trusted footer after a random
  per-run nonce/delimiter generated by the wrapper and parse only after that
  delimiter, or strip all marker-like lines from command output before parsing).
  Add a test exporting/printing a secret.
- **Acceptance check:** Secrets in env values or spoofed markers do not appear
  in the stored session doc or `history()`; normal cwd/env persistence still
  works.

### S2-4 — Medium — sqlmap parser stores unredacted URLs in `location` and `facts`

- **Evidence:** `aegis/tool_parsers.py:298` (`location={"url": url[:500], ...}`)
  and `aegis/tool_parsers.py:309` (`facts.append(... "url": url[:500])`) use
  raw tool-output URL text. The `_finding` helper (`aegis/tool_parsers.py:103-110`)
  redacts title/snippet/description/remediation but not `location`. Semgrep
  `path` is also stored raw (`aegis/tool_parsers.py:380,390`).
- **Why it matters:** Tool stdout is untrusted; URLs frequently carry tokens or
  credentials in query/userinfo. Normalized findings/facts can leak them into
  evidence, findings and report paths, breaking the redaction rule.
- **Required fix:** Apply `_redact` to all `location` values and `facts` fields
  derived from tool output (URLs, paths, banner/product strings); add a golden
  fixture with a secret token in a URL query and assert it is absent from parsed
  output.
- **Acceptance check:** Parser output contains no raw fixture token in findings,
  facts or locations; existing parser tests still pass.

### S2-5 — Medium — Operator takeover/hand-back silently swallows audit event failure

- **Evidence:** `aegis/sessions.py:832-856`: after `_put_doc(doc)` the
  `browser_events` store put is wrapped in `except Exception: pass`, and the
  method returns success with the new control state.
- **Why it matters:** Fail-closed and audit rules require audit-write failures to
  deny or surface, not disappear. An operator takeover/hand-back can be recorded
  in session state without a durable event and with no error to the caller.
- **Required fix:** Raise `ToolError("AUDIT_WRITE_FAILED", ...)` (or write a
  durable audit-gap marker and fail the transition) when the event write fails;
  do not report success. Add a fault-injected store test.
- **Acceptance check:** A failing `browser_events` write surfaces an error and
  does not return a successful takeover/hand-back result.

### S2-6 — Low — Handoff token and operator control are advisory, not enforced

- **Evidence:** `aegis/sessions.py:543-576`: `browser()` accepts
  `handoff_token=None` and does not check `operator_control.state` before driving
  the browser; `_set_operator_control` only records state. The module docstring
  labels takeover as "control state only", but method-level callers get no
  enforcement.
- **Why it matters:** Callers may assume takeover blocks agent browser actions
  or that a handoff token is required; neither is true.
- **Required fix (low):** Enforce refusal while `operator_control.state ==
  "OPERATOR"` unless an operator hand-back occurred, or document explicitly at
  `browser()`, `takeover()` and `handback()` that these are audit/control
  records only and are not an authorization gate. Keep the honest cap label.

### S2-7 — Low — Tunnel parser and receipt hardening gaps

- **Evidence:** `aegis/proxy.py:918-930` stops reading headers on overflow or
  `Content-Length` parse failure but still proceeds with partial headers and
  builds a sentinel body; chunked inner bodies are not read (`_serve_tunnel`
  only reads `Content-Length`). `aegis/proxy.py:884` wraps the CONNECT socket
  without a socket timeout; `_serve_tunnel` `readline` also has no timeout, so a
  stalled client can hold a handler thread. `aegis/proxy.py:692` places raw
  `authority` in `extra["tunnel_host"]`, which bypasses `_safe_preview`; in the
  current server path the authority is pre-validated by `prepare_connect`, but a
  direct caller of `handle_tunnel_request` with a malformed authority would store
  it unredacted (e.g. `user:pass@host:443`).
- **Why it matters:** Minor DoS and redaction edge cases; no bypass found because
  every accepted request still re-runs egress/scope checks and forwarding strips
  `Content-Length`/`Transfer-Encoding`.
- **Required fix (low):** Reject header overflow/invalid framing with 400/431
  and close; set a socket timeout for tunnel handshake/read; sanitize
  `tunnel_host` through `_safe_preview` and only include it for validated
  authorities.

### S2-8 — Low — Truthful production telemetry labels and parser robustness

- **Evidence:** `aegis/crypto.py:197-206` in production mode with native crypto
  missing reports `active_backend: "unavailable"` but `active_label` as the
  pure label (`ED25519_LABEL_PURE` / `AEAD_LABEL_V2_PURE`), which misstates the
  active label in `crypto_info()`. `aegis/tool_parsers.py:444` casts
  `nmap` `portid` with `int(...)` without catching `ValueError`, so malformed
  nmap XML raises out of `parse_tool_output` instead of returning a
  malformed/incomplete document; `aegis/tool_parsers.py:418` parses untrusted
  XML with stdlib `ElementTree` (no explicit entity-expansion limit in this
  code; relies on expat amplification limits and sandbox output cap).
- **Why it matters:** Misleading telemetry; malformed untrusted tool output can
  raise instead of failing closed with incomplete coverage (robustness).
- **Required fix (low):** Report an `"unavailable"` label in `crypto_info()`;
  catch non-numeric ports in nmap parsing and mark the host/coverage partial;
  consider rejecting DTD/entity declarations before XML parse.

## 3. What was NOT verified

- Positive TLS MITM certificate generation and handshake: `cryptography` is not
  installed in this VM; `tests.test_proxy` positive loopback TLS test skipped
  (`Ran 53 tests ... OK (skipped=1)`).
- Native `cryptography` signing/AEAD paths in production mode (skipped without
  the package).
- Docker/Compose/Kind image builds, worker/proxy containers in production mode,
  Kubernetes seccomp enforcement, rootless Podman/gVisor, AppArmor/SELinux.
- Real Nuclei, sqlmap, Semgrep, nmap binaries or tool images; Semgrep taint rule
  pack was not executed (stdlib taint fallback only).
- Browser driver container, Playwright session execution, console live view.
- PostgreSQL/CI jobs and the full test suite (only focused modules were run:
  `python3 -m unittest tests.test_proof_classes tests.test_proof_harness
  tests.test_proof_semantics tests.test_proof_plugins tests.test_tools_active
  tests.test_tool_parsers tests.test_tool_manifests tests.test_static_analysis
  tests.test_v3_runtime_hardening tests.test_crypto tests.test_sandbox` → 146
  tests OK, skipped=1; `tests.test_proxy tests.test_sessions tests.test_browser`
  → 53 tests OK, skipped=1).
- No mutation/false-proof attempt was run against the new impact oracles beyond
  reading the code paths; S2-1/S2-2 are code-evidence findings.

## 4. Verdict

CHANGES REQUIRED
