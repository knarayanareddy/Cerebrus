# V3 Wave 2 — Round 2 Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent security architecture critic.
Scope: pushed head `22186a82fcf01563c26262cf0fbb716a2e91fcac` on
`freebuff/production-roadmap` (tree `4ac4c6163695cc31a0a930955f455741c6061f11`,
equal to local HEAD `3283e267`), over base `9e82b147`; Wave 2 items V3-03,
V3-04, V3-05, V3-06. Reviewer did not implement this wave.

The reviewer read the round-1 Security, Correctness & Assurance and Product
records, the fix record, and the current Wave 2 code. CI run `53135901640` and
Security run `53135901648` reportedly passed on the reviewed head; those results
are recorded facts, not a substitute for this review.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Trust boundaries and policy gating | 7/10 | Harnesses remain behind R3/strong approvals/loopback scope; new IDOR oracle can still record false impact using the privileged lab `admin` account (S2R2-1). |
| Proof semantics (`proof.harness` impact) | 4/10 | The IDOR oracle accepts `requester=admin`, and trusted verification omits the IDOR `private_url` and SSRF `events_url` controls from its binding (S2R2-1, S2R2-3). |
| Crypto defaults | 8/10 | Production mode refuses the pure backend and labels unavailable native crypto honestly; native paths and image builds remain unverified here. |
| Sandbox / runtime isolation | 7/10 | Production mode forces seccomp and forbids the insecure fallback; VM seccomp tests pass. Rootless/gVisor, AppArmor/SELinux and image runtime remain unverified. |
| Proxy / egress / TLS MITM | 7/10 | Inner requests re-check authority, Host, egress, method and redirects; CONNECT writes a success receipt before the TLS handshake (S2R2-5). Positive TLS path unverified locally. |
| Sessions and auth hand-off | 6/10 | Operator takeover blocks agent actions and handoff stores only digests; normal browser actions still swallow `browser_events` audit failures (S2R2-4), and the persistent-session footer can be spoofed by same-shell builtins (S2R2-6). |
| Tool parsers / static analysis | 6/10 | Findings and locations are redacted, but normalized facts still leak secrets from untrusted Nuclei `template-id` and Semgrep `check_id` values (S2R2-2). |
| Secrets and redaction | 6/10 | Session env/state and parser findings are redacted; parser facts leak remains. |
| Test coverage of security properties | 7/10 | 237 focused tests pass (2 skipped); no tests cover admin-requester false proof, parser facts secret leak, or normal browser-event audit failure. |

## 2. Findings

### S2R2-1 — High — IDOR impact oracle accepts the privileged `admin` account as requester and records false impact

- **Where:** `aegis/proof_harnesses.py:1135-1139` (principal format and
  distinctness only), `aegis/proof_harnesses.py:515-538`
  (`validate_oracle_evidence` only checks owner/requester distinctness),
  `aegis/proof_harnesses.py:966-979` (harness condition), and
  `labs/vulnerable_app/app.py:51,136-140` (`admin` is a valid session account
  and the lab intentionally grants admin read access to every object).
- **Evidence (reproduced):** Running `_HARNESS_SCRIPT` with
  `harness=idor_two_account`, `url=/lab/objects/obj-alice-1`,
  `control_url=/lab/objects/obj-private-1`, `private_url=/lab/objects/obj-private-1`,
  `owner=alice`, `requester=admin`, `equal_privilege=bob`, `object_id=obj-alice-1`
  against the loopback lab returned:
  `{"impact_demonstrated": true, "proof_level": "IMPACT_DEMONSTRATED", ...,
  "oracle_evidence": {"owner_principal": "alice", "requester_principal": "admin",
  "cross_object_status": 200, "cross_object_owner": "alice", ...}}`.
  The lab's `_lab_object` grants `admin` read access to every object, so this is
  authorized access, not an IDOR. `_proof_harness_tool` allows `"admin"` because
  the principal regex accepts it, and `validate_oracle_evidence` has no
  non-privileged-principal check. The same payload therefore passes
  `build_harness_contract` and `verify_harness_payload`.
- **Why it matters:** The agent chooses the principals. It can pick the
  privileged ``admin`` account as requester and satisfy every status/owner
  assertion using the normal admin read path, obtaining `IMPACT_DEMONSTRATED`
  proof with no cross-account ownership defect. This weakens the
  evidence-before-severity invariant and the V3-06 oracle acceptance criteria.
- **Required fix:** Restrict IDOR oracle principals to the pinned fixture's
  non-privileged member accounts (`alice`, `bob`, `carol`) and reject `admin`
  and unknown names in both the tool (`_proof_harness_tool`) and the trusted
  verifier (`validate_oracle_evidence`, including `cross_object_owner`). Add
  negative tests for `requester=admin`, `owner=admin`/`cross_object_owner=admin`
  and an unknown principal, asserting both `build_harness_contract` and
  `verify_harness_payload` reject them, while the normal non-admin pair still
  verifies.
- **Acceptance check:** No principal set containing `admin` or a non-fixture
  name can produce or verify an `IMPACT_DEMONSTRATED` payload; the valid
  alice/bob/carol loopback pair still verifies.

### S2R2-2 — Medium — Parsed tool facts still leak secrets from untrusted Nuclei and Semgrep fields

- **Where:** `aegis/tool_parsers.py:243-244` (`nuclei` fact `template_id`
  uses raw `str(template_id)[:120]`), `aegis/tool_parsers.py:408-409`
  (`semgrep` fact `rule_id` uses raw `check_id[:160]`). Findings and locations
  are redacted by `_finding`/`_redact_location`, but these fact fields are not.
- **Evidence (reproduced):** With
  `secret = "sk-real-secret-value-1234567890"`, a Nuclei JSONL record with
  `"template-id": "tpl-" + secret` parses to a fact containing
  `"template_id": "tpl-sk-real-secret-value-1234567890"`; a Semgrep result with
  `"check_id": "rule." + secret` parses to a fact containing
  `"rule_id": "rule.sk-real-secret-value-1234567890"`. In both cases the secret
  is present in the serialized normalized document's `facts` (even though the
  matching finding's `rule_id` is redacted).
- **Why it matters:** Tool output is untrusted and can contain credentials in
  URLs, paths, rule ids or template ids. The round-1 S2-4 required fix was to
  redact all fact fields derived from tool output; the incomplete fix still
  lets a secret enter stored parser evidence and downstream reports, violating
  AGENTS rule 5.
- **Required fix:** Pass every tool-derived fact value through `_redact` and
  apply the same length caps used in findings (`template_id`, `rule_id`,
  `asset`, and any future fact fields). Add tests with a secret in Nuclei
  `template-id` and Semgrep `check_id` asserting the secret is absent from the
  full serialized parsed document (findings, facts, locations, provenance).
- **Acceptance check:** The secret appears nowhere in the parsed document for
  the Nuclei and Semgrep fixtures; existing parser tests still pass.

### S2R2-3 — Medium — Trusted-layer impact binding omits IDOR `private_url` and SSRF `events_url` controls

- **Where:** `aegis/proof_harnesses.py:463-498` (`_validate_impact_binding`
  receives only `url`, `control_url`, `oracle`, `source_sha256`),
  `aegis/proof_harnesses.py:677-694` and `770-799` (payload/digest contain no
  `private_url` or `events_url`), `aegis/proof_harnesses.py:1150-1157`
  (IDOR tool-side same-origin check for `private_url`), and
  `aegis/proof_harnesses.py:1165-1173` (SSRF tool-side only checks origin for
  `callback_url` and `events_url`, not their lab paths).
- **Evidence:** The round-1 AS2-2/S2-1/S2-2 required fix says impact harness
  verification must bind the pinned fixture, loopback origin and lab paths for
  all oracle URLs. Current trusted verification checks `url` and `control_url`
  paths (`/lab/objects/<object_id>`, `/lab/ssrf/fetch`, `/lab/ssrf/callback`)
  but the IDOR equal-privilege/unauthenticated control URL (`private_url`) and
  the SSRF callback ledger URL (`events_url`) are absent from the payload and
  digest, so `verify_harness_payload` cannot re-check their origin, path or
  target. The tool-side check for `events_url` also omits the `/lab/ssrf/events`
  path check. A payload can claim the 403/401 IDOR controls or the callback
  hit counts without any verifier-visible binding to the lab control paths.
- **Why it matters:** `record_proof` is the trusted boundary that must not rely
  on action-layer checks. Omitting the control URLs leaves a gap in the claim
  that an impact payload was produced against the pinned lab fixture and the
  intended negative-control endpoints, weakening the round-1 binding fix.
- **Required fix:** Carry `private_url` and `events_url` in the harness contract
  payload and observable digest; in `_validate_impact_binding` require
  `private_url` to share the loopback origin and address a distinct
  `/lab/objects/` path, and require `events_url` to share the origin with path
  `/lab/ssrf/events`; enforce the same paths in `_proof_harness_tool`. Add
  negative verification tests that mutate/remove `private_url` or `events_url`
  (wrong origin, wrong path, missing) and expect rejection; keep the positive
  oracle tests passing.
- **Acceptance check:** A payload with a missing, non-loopback, different-origin
  or wrong-path `private_url`/`events_url` fails `verify_harness_payload` and
  `record_proof`; the valid IDOR and SSRF payloads still verify.

### S2R2-4 — Medium — Normal browser action swallows `browser_events` audit-write failures

- **Where:** `aegis/sessions.py:701-722` (`browser()` writes the
  `browser_events` completion record inside `try: ... except Exception:
  pass` after persisting the chunk/evidence, then returns success).
- **Evidence:** Code path review. `test_operator_control_audit_write_failure_is_not_swallowed`
  covers only `takeover()`/`handback()` (`_set_operator_control`), not the
  normal `browser()` action path. If the store rejects the `browser_events`
  write during a browser action, the method still returns a completed result
  with a text chunk and evidence id, and no durable browser event exists.
- **Why it matters:** AGENTS rule 3 requires audit-write failures to deny or
  error, never allow/silently pass. An operator or reviewer cannot rely on the
  browser event ledger to be complete for completed actions, which is a
  fail-open audit gap in the Wave 2 browser session path.
- **Required fix:** On a `browser_events` write failure in `browser()`, raise
  `ToolError("AUDIT_WRITE_FAILED", ...)` (or record a durable audit gap and
  fail the result), consistent with `_set_operator_control`; add a
  fault-injected store test asserting the error surfaces and no successful
  completion is returned.
- **Acceptance check:** A failing `browser_events` write during `browser()`
  surfaces `AUDIT_WRITE_FAILED` and does not return a completed browser result.

### S2R2-5 — Low — CONNECT writes a success receipt before the TLS handshake (carried AS2-3)

- **Where:** `aegis/proxy.py:669-678` (`prepare_connect` persists
  `blocked=False`, `status=200`, `tunnel_mitm=True` before returning the SSL
  context), `aegis/proxy.py:868-887` (`do_CONNECT` wraps the socket and
  swallows handshake errors without a terminal failed receipt).
- **Evidence:** Code path review; a client that rejects the ephemeral
  certificate or closes during the handshake leaves a success-looking CONNECT
  receipt. This is the open Low finding AS2-3 from round 1.
- **Why it matters:** Evidence accuracy only; every inner request is still
  re-checked and blocked on failure, so there is no authorization bypass.
- **Required fix (low):** Emit a terminal handshake outcome receipt
  (`handshake_failed`/blocked) or mark the pre-handshake receipt pending and
  update it after the handshake; add a loopback rejection test.
- **Acceptance check:** Failed handshake produces a failed/blocked terminal
  receipt; successful handshake still records expected receipts.

### S2R2-6 — Low — Persistent-session footer delimiter is visible to the command inside the same shell

- **Where:** `aegis/sessions.py:422-456` (random `footer_marker` embedded in
  the `sh -c` script), `aegis/sessions.py:458-496` (marker lines parsed only
  after the first matching footer line).
- **Evidence:** The command runs in the same shell that later executes
  `printf '<footer_marker>'`; it can override the `printf` function/builtin or
  read `/proc/$$/cmdline` to find the footer token and emit spoofed
  `__AEGIS_STATE__`/`__AEGIS_ENV__` lines. Persisted values are redacted and
  capped, and paths are constrained to `/work`, so impact is limited to
  misleading persisted session state, not secret disclosure or sandbox escape.
- **Why it matters:** The docstring says command output cannot spoof persisted
  state; the random delimiter raises the bar but is not a hard boundary inside
  the same shell.
- **Required fix (low):** Have the trusted wrapper emit state/env/footer from
  data not accessible to the command (for example a dedicated parent-side
  capture with a fixed read order, or ignore shell functions and reset builtins
  before emitting markers); keep redaction/caps. Add a test for a command that
  defines `printf()` or prints a fake footer.
- **Acceptance check:** A command that shadows `printf` or prints a spoofed
  footer cannot change persisted `cwd_rel`/`env`/`prompt_ready`.

## 3. What was NOT verified

- Full Python suite on this head (only focused suites were run by this
  reviewer): `python3 -m unittest tests.test_proof_classes
  tests.test_proof_harness tests.test_proof_semantics
  tests.test_proof_plugins tests.test_tools_active tests.test_tool_parsers
  tests.test_tool_manifests tests.test_static_analysis
  tests.test_v3_runtime_hardening tests.test_crypto tests.test_sandbox
  tests.test_proxy tests.test_sessions tests.test_browser
  tests.test_benchmark_schema` -> `Ran 237 tests ... OK (skipped=2)`.
- Native `cryptography` paths: production native signing/AEAD, TLS MITM
  certificate generation/handshake, and image installs. `cryptography` is not
  installed in this VM, so the positive MITM test and native-crypto production
  test were skipped.
- Docker/Compose/Kind image builds, worker/proxy containers in production mode,
  Kubernetes seccomp enforcement, rootless Podman/gVisor, AppArmor/SELinux.
- Real Nuclei, sqlmap, Semgrep and nmap binaries; parser tests use golden/fake
  outputs and the Semgrep rule pack is not executed.
- Browser driver container, Playwright execution, console live view.
- PostgreSQL/CI job execution locally and live GitHub push/CI logs (CI and
  Security results on `22186a82` were reported to this reviewer, not re-run by
  this reviewer).
- No mutation/false-proof attempt was run beyond the reproduced IDOR
  admin-requester script and parser secret fixtures above.

## 4. Verdict

CHANGES REQUIRED
