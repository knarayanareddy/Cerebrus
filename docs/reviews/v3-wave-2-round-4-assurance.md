# V3 Wave 2 — Round 4 Correctness & Assurance Review

Date: 2027-01-01. Reviewer: fresh independent correctness/assurance critic. Scope:
exact pushed Wave 2 head `429d044e234ff31ccbf6ff33905bc0231348c97a` on
`freebuff/production-roadmap`; its tree
`d735512e71b35548dbe7efe4ab40a0896d6a5351` equals local HEAD
`e53ea7e2e265c2b8dbe058ac6da14416eace8e6e` on branch
`freebuff/186f5358ba4d2835c4843a04` over base `9e82b147` (items V3-03, V3-04,
V3-05, V3-06). The reviewer did not implement Wave 2 or its fixes. The reviewer
read the round-1 through round-3 review and fix records and checked the
round-3 claims against the current tree.

Reported facts: CI run `53142113525` and Security run `53142113545` passed on
pushed head `429d044e`; the full local Python suite on prior fixed commit
`0276f1c9` ran 1203 tests OK (skipped=15); round-3 Security and Assurance
returned `NO FURTHER REQUIRED CHANGES`, and round-3 Product returned
`CHANGES REQUIRED` with PR2R3-1 fixed in `e53ea7e2`. This reviewer reran the
focused suites below.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Evidence chain and proof levels | 8/10 | Impact harnesses require the measured pinned lab asset-root hash (`lab_app_info`), and non-pinned roots fail closed before the sandbox runs. |
| Impact-oracle binding and oracle evidence | 8/10 | IDOR and SSRF bind non-privileged principals, control/private/events URLs, own-object identity and exact lab paths in evidence, contract and observable digest; trusted verification rejects mutated bindings. |
| Truncation and coverage propagation | 8/10 | Parser coverage is recorded under the active run id through `ToolContext.run_id` and broker objective lookup; focused tests pass. Full runner manifest/exit integration was not re-exercised here. |
| Sessions, persistence and handoff | 8/10 | Browser audit-write failure raises `AUDIT_WRITE_FAILED`; session/evidence writes still precede the event write (Low). Operator takeover blocks agent actions and hand-back works. |
| Crypto and runtime production modes | 7/10 | `cryptography==51.0.1` is pinned in worker, proxy, CI and audit requirements; production fail-closed and sandbox tests pass; native crypto paths remain skipped in this VM. |
| Proxy, tunnel framing and receipts | 7/10 | Inner-request re-checks and framing/timeout tests pass; CONNECT still persists a success receipt before the TLS handshake (Low). |
| Tool parsers, taint and autofix gates | 8/10 | Versioned parsers normalize findings/facts/coverage, redact fact/location fields and mark failures incomplete; all parser fixtures are golden/fake outputs. |
| Tests and fake-vs-live honesty | 8/10 | Focused suites ran 184 tests, `OK (skipped=2)`; release-artifact tests ran 39 tests, `OK`; negative tests cover admin/unknown principals, non-pinned roots, URL bindings, parser secret facts and browser audit failure; caps stay labelled. |
| Fix record vs code | 8/10 | Round-2 and round-3 fixes match the code; the only overstatement is the known Low about `validate_oracle_evidence` alone not checking cross-URL distinctness. |

## 2. Findings

No Blocker, High or Medium findings were found on pushed head `429d044e`.

### AS2R4-1 — Low — Direct `validate_oracle_evidence` still omits cross-URL distinctness checks

- **Where:** `aegis/proof_harnesses.py:540-596` (`validate_oracle_evidence`
  IDOR/SSRF branches) versus `aegis/proof_harnesses.py:494-529`
  (`_validate_impact_binding`).
- **Evidence:** Code inspection: `validate_oracle_evidence` checks the private
  URL path and own object shape, while the check that `private_url` differs
  from the control/own object (`private_object_id in (object_id,
  own_object_id)`) and that SSRF `callback_url == control_url` is in
  `_validate_impact_binding`. `build_harness_contract`,
  `verify_harness_payload` and `FindingService.record_proof` call both, so the
  trusted paths remain closed. Carried from round-3 AS2R3-1/S2R3-1.
- **Why it matters:** Defense-in-depth only for a direct caller of the public
  helper alone; no proof-upgrade bypass through the trusted verifier.
- **Required fix (optional Low):** Add the cross-URL equality checks inside
  `validate_oracle_evidence` as well.
- **Acceptance check:** A direct helper call with private path equal to
  own-object id returns `PROOF_ORACLE_EVIDENCE_INVALID`; positive fixtures
  still verify.

### AS2R4-2 — Low — Browser action persists session/evidence before audit event write

- **Where:** `aegis/sessions.py:662-725` (`SessionManager.browser`).
- **Evidence:** Code inspection: `_put_doc` and `_record_evidence` run before
  the `browser_events` put; on an event-store failure the caller now receives
  `AUDIT_WRITE_FAILED` (round-2 fix holds), but the persisted chunk/evidence
  remains without a browser event. Carried from round-3 AS2R3-2/S2R3-2.
- **Why it matters:** Minor audit-consistency gap; no silent success is
  returned and no new browser event is written.
- **Required fix (optional Low):** Write the event before committing the
  session document, or record a durable audit-gap marker on failure.
- **Acceptance check:** On fault-injected event failure, no completed-looking
  chunk/evidence remains without a matching event or failure marker.

### AS2R4-3 — Low — Harness docstring says four requests while the limit is five

- **Where:** `aegis/proof_harnesses.py:28` (module docstring), `:108`
  (`MAX_HARNESS_REQUESTS = 5`), SSRF script (five requests).
- **Evidence:** Code/docstring mismatch only; tests and limit agree on five.
  Carried from round-2/round-3.
- **Why it matters:** Minor documentation accuracy.
- **Required fix (optional Low):** Change the docstring to five.
- **Acceptance check:** Docstring matches the constant.

### AS2R4-4 — Low — `asset` is not in the observable digest

- **Where:** `aegis/proof_harnesses.py:410-455` (`_observable_digest`),
  `aegis/findings.py:827-828` (`record_proof` separately checks asset).
- **Evidence:** Code inspection: a standalone `verify_harness_payload` caller
  can mutate `payload["asset"]` and still verify; `record_proof` rejects an
  asset mismatch against the finding before accepting impact. Carried from
  round-2/round-3.
- **Why it matters:** No trusted-layer bypass; one binding field is outside the
  digest.
- **Required fix (optional Low):** Include `asset` in the digest or check it
  in `verify_harness_payload`.
- **Acceptance check:** A mutated `asset` fails standalone verification.

### AS2R4-5 — Low — CONNECT success receipt is written before the TLS handshake

- **Where:** `aegis/proxy.py:623-678` (`prepare_connect`),
  `aegis/proxy.py:863-887` (`do_CONNECT`).
- **Evidence:** Code inspection: the 200/`tunnel_mitm=True` receipt is written
  before `wrap_socket`; a failed handshake leaves a success-looking receipt.
  Carried from round-1 AS2-3 / round-2 S2R2-5.
- **Why it matters:** Evidence accuracy only; every inner request is still
  re-checked, so there is no authorization bypass.
- **Required fix (optional Low):** Emit a terminal failed-handshake receipt or
  mark the pre-handshake receipt pending and update it after the handshake.
- **Acceptance check:** A failed handshake produces a failed/blocked receipt;
  a successful handshake still records the expected receipts.

### AS2R4-6 — Low — Residual fixture-server attestation note

- **Where:** `aegis/proof_harnesses.py:1289-1310` (`_proof_harness_tool` uses
  `lab_app_info(root)` plus the caller's loopback URL).
- **Evidence:** The measured asset-root hash proves the pinned lab source is
  under the asset root, but it does not cryptographically attest that the HTTP
  server at the loopback URL runs that source. This is the accepted round-2
  asset-root design and is recorded as a residual cap, not a new bypass beyond
  that accepted design.
- **Why it matters:** Documented residual cap; trusted-layer URL/origin/path
  binding and the loopback constraint still apply.
- **Required fix (optional Low):** Consider fixture-process attestation in a
  later wave; keep the cap documented.
- **Acceptance check:** None required for Wave 2 closure.

## 3. What was NOT verified

- Full Python suite on `429d044e`/`e53ea7e2` was not rerun by this reviewer;
  the 1203-test result on `0276f1c9` is supplied evidence, and `e53ea7e2` only
  changes roadmap/review records plus the round-3 product documentation fix.
- Focused suites run by this reviewer:
  `tests.test_proof_classes tests.test_proof_harness
  tests.test_proof_semantics tests.test_proof_plugins tests.test_proof
  tests.test_tool_parsers tests.test_tool_manifests tests.test_static_analysis
  tests.test_proxy tests.test_sessions tests.test_browser
  tests.test_v3_runtime_hardening` -> `Ran 184 tests in 31.853s`,
  `OK (skipped=2)`; `tests.test_release_artifacts` -> `Ran 39 tests in 9.666s`,
  `OK`.
- Native `cryptography` paths: production native signing/AEAD and positive
  CONNECT TLS MITM handshake/certificate generation (skipped without the
  package).
- Remote CI/Security results on `429d044e` are supplied facts; this reviewer
  did not re-fetch GitHub logs. CI/Security on `22186a82` were prior-head
  evidence only.
- Docker/Compose/Kind image builds and scans locally, worker/proxy containers
  in production mode, Kubernetes seccomp enforcement, rootless Podman/gVisor,
  AppArmor/SELinux.
- Real Nuclei/sqlmap/Semgrep/nmap binaries and tool images; parser tests use
  golden/fake outputs, and the Semgrep draft taint rule pack was not executed.
- Browser driver container, Playwright execution, console live view.
- PostgreSQL tests, Go tests and console typecheck/test/build locally.
- No end-to-end live `ActionBroker` + policy + `proof.harness` + evidence store
  + `record_proof` run on this head; tool tests mock `run_sandboxed`, and
  positive oracle tests execute `_HARNESS_SCRIPT` directly against the
  loopback lab.
- No mutation beyond focused test execution and inspection was attempted.

## 4. Verdict

NO FURTHER REQUIRED CHANGES
