# V3 Wave 2 — Round 3 Correctness & Assurance Review

Date: 2027-01-01. Reviewer: fresh independent correctness/assurance critic. Scope:
exact fixed local Wave 2 tree at commit
`0276f1c91e84e46fbd90a45e1910558653bfe4a6` on branch
`freebuff/186f5358ba4d2835c4843a04`, which is the local round-2 fix commit after
pushed head `22186a82fcf01563c26262cf0fbb716a2e91fcac` on
`freebuff/production-roadmap` (tree `4ac4c6163695cc31a0a930955f455741c6061f11`)
over base `9e82b147`; items V3-03, V3-04, V3-05, V3-06. The reviewer did not
implement Wave 2 or the prior fixes. The reviewer read the round-1 and round-2
review records and fix records and checked the claims against the code and
tests. CI run `53135901640` (all 12 jobs) and Security run `53135901648` passed
on `22186a82`; commit `0276f1c9` is local and has not been pushed or CI-run.
The reported full local Python suite on `0276f1c9` is `Ran 1203 tests ...
OK (skipped=15)`; this reviewer ran the focused suite below.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Evidence chain and proof levels | 8/10 | Impact fixture measurement now reads the asset root and requires the measured SHA-256 to equal `PINNED_LAB_SHA256`; non-pinned roots fail closed before the sandbox runs. |
| Impact-oracle binding and oracle evidence | 8/10 | IDOR and SSRF bind control URLs, own-object identity, non-privileged principals and exact lab paths in the payload and observable digest; trusted verification re-checks them and rejects forged mutations. |
| Truncation and coverage propagation | 8/10 | `ToolContext.run_id` and broker objective lookup place parser coverage under the active run; focused run-id coverage tests pass. Full runner manifest/exit integration was not re-exercised here. |
| Sessions, persistence and handoff | 8/10 | Browser actions now raise `AUDIT_WRITE_FAILED` on event-store failure; normal completion still writes the browser event. Session state is persisted before the event write, so a failed write leaves a chunk/evidence record without a browser event (Low). |
| Crypto and runtime production modes | 7/10 | Final pushed head pins `cryptography==51.0.1`; production fail-closed and sandbox tests pass here; native crypto paths remain skipped in this VM. |
| Proxy, tunnel framing and receipts | 7/10 | Round-1 framing/timeout fixes and focused proxy tests pass; CONNECT still writes a success receipt before the TLS handshake (carried Low). |
| Tool parsers, taint and autofix gates | 8/10 | Facts and locations are redacted; new Nuclei `template-id` and Semgrep `check_id` secret tests pass; all parser fixtures are golden/fake outputs. |
| Tests and fake-vs-live honesty | 8/10 | Focused suites ran 184 tests, `OK (skipped=2)`; tool tests now use a pinned lab `app.py` root and negative tests cover admin principals, URL bindings and non-pinned roots; caps stay labelled. |
| Fix record vs code | 8/10 | Round-2 claims mostly match the code; one fix-record sentence overstates `validate_oracle_evidence` alone (Low). |

## 2. Findings

### AS2R3-1 — Low — `validate_oracle_evidence` alone accepts a private control URL equal to the own object

- **Where:** `aegis/proof_harnesses.py:531-592` (`validate_oracle_evidence`),
  `aegis/proof_harnesses.py:468-526` (`_validate_impact_binding`).
- **Evidence (reproduced):** Calling
  `validate_oracle_evidence(proof_plugin("idor_two_account"), evidence, impact=True)`
  with `owner_principal=alice`, `requester_principal=bob`,
  `object_id=obj-alice-1`, `own_object_id=obj-bob-1`,
  `private_url=http://127.0.0.1:8080/lab/objects/obj-bob-1` and the expected
  statuses returns `(True, '', {...})`. The distinctness check for
  `private_url` against `own_object_id`/`control_url` lives only in
  `_validate_impact_binding`, so `build_harness_contract` and
  `verify_harness_payload` still reject the same evidence with
  `PROOF_ORACLE_EVIDENCE_INVALID`. The same split exists for SSRF
  `callback_url` versus `control_url`.
- **Why it matters:** The trusted verifier is closed because it calls both
  functions. A caller that uses the public `validate_oracle_evidence` helper
  alone can treat self-contradictory evidence as valid, and the round-2 fix
  record says this helper checks distinct object paths, which is only partly
  true.
- **Required fix (optional low):** Move the private/own-object and
  callback/control equality checks into `validate_oracle_evidence` as well, or
  state precisely in the fix record that the cross-URL distinctness check is in
  `_validate_impact_binding`.
- **Acceptance check:** A contradictory IDOR/SSRF oracle evidence object returns
  `PROOF_ORACLE_EVIDENCE_INVALID` from both helpers, and the positive fixtures
  still verify.

### AS2R3-2 — Low — Browser action persists chunk/evidence before the audit event write

- **Where:** `aegis/sessions.py:662-725` (`SessionManager.browser`).
- **Evidence:** `_put_doc(doc)` (`aegis/sessions.py:678`) and
  `_record_evidence(...)` (`aegis/sessions.py:679`) run before the
  `browser_events` store put (`aegis/sessions.py:699-724`). If the event store
  raises, the caller now gets `ToolError("AUDIT_WRITE_FAILED")` (round-2 fix
  holds), but the session already shows the new chunk and the evidence
  artifact exists without a matching browser event.
- **Why it matters:** Audit evidence is not atomic: a failed action leaves
  persisted completion records that look successful in session history.
  The caller receives an error and no new browser event is written, so this is
  an accuracy/consistency gap, not a silent success.
- **Required fix (optional low):** Write the browser event before committing
  the session document (or record a durable audit-gap marker and mark the
  chunk/evidence incomplete on failure).
- **Acceptance check:** On an event-store failure, no completed-looking chunk
  or evidence artifact is left without an audit record, or a durable failure
  marker is recorded.

### AS2R3-3 — Low — Harness docstring still says four requests while the limit is five

- **Where:** `aegis/proof_harnesses.py:28` (module docstring), `:108`
  (`MAX_HARNESS_REQUESTS = 5`), and the SSRF script (five requests).
- **Evidence:** Code and tests agree on the limit of five; the docstring still
  says "cap requests at four". Carried from round-2 AS2R2 L1.
- **Why it matters:** Minor documentation mismatch; no behavior defect.
- **Required fix (optional low):** Update the docstring to five.
- **Acceptance check:** Docstring and constant agree.

### AS2R3-4 — Low — `asset` is not in the observable digest

- **Where:** `aegis/proof_harnesses.py:410-455` (`_observable_digest`),
  `aegis/findings.py:827-828` (`record_proof` checks asset separately).
- **Evidence:** A standalone `verify_harness_payload` caller can mutate
  `payload["asset"]` and still verify; `record_proof` still checks the asset
  against the finding before accepting impact.
- **Why it matters:** No proof-upgrade bypass through `record_proof`, but the
  payload digest omits one binding field. Carried from round-2 AS2R2 L3.
- **Required fix (optional low):** Include `asset` in the digest or check it
  in `verify_harness_payload`.
- **Acceptance check:** A mutated `asset` fails standalone verification.

### AS2R3-5 — Low — CONNECT success receipt is written before the TLS handshake

- **Where:** `aegis/proxy.py:623-678` (`prepare_connect`),
  `aegis/proxy.py:863-887` (`do_CONNECT`).
- **Evidence:** The 200/`tunnel_mitm=True` receipt is persisted before
  `wrap_socket`; a failed handshake leaves a success-looking receipt.
  Carried from round-1 AS2-3 / round-2 S2R2-5.
- **Why it matters:** Evidence accuracy only; inner requests are still
  re-checked on every request, so there is no authorization bypass.
- **Required fix (optional low):** Emit a terminal failed-handshake receipt or
  mark the pre-handshake receipt as pending and update it.
- **Acceptance check:** A failed handshake produces a failed/blocked terminal
  receipt; a successful handshake still records the expected receipts.

## 3. What was NOT verified

- Focused suites run by this reviewer:
  `tests.test_proof_classes tests.test_proof_harness
  tests.test_proof_semantics tests.test_proof_plugins tests.test_proof
  tests.test_tool_parsers tests.test_tool_manifests
  tests.test_static_analysis tests.test_proxy tests.test_sessions
  tests.test_browser tests.test_v3_runtime_hardening` -> `Ran 184 tests`,
  `OK (skipped=2)` (native production crypto and positive TLS MITM skipped).
- Full Python suite on `0276f1c9` (reported `Ran 1203 tests ... OK
  (skipped=15)`) was not re-run by this reviewer.
- Native `cryptography` paths: production signing/AEAD, positive CONNECT TLS
  MITM handshake and certificate generation.
- Docker/Compose/Kind image builds, worker/proxy containers in production mode,
  Kubernetes seccomp enforcement, rootless Podman/gVisor, AppArmor/SELinux.
- Remote CI/Security runs were not re-executed here; run IDs `53135901640` and
  `53135901648` on `22186a82` are supplied head evidence. The fixed local tree
  `0276f1c9` is not yet pushed or CI-run.
- Real Nuclei/sqlmap/Semgrep/nmap binaries and tool images; parser tests use
  golden/fake outputs, and the local Semgrep taint rule pack was not executed.
- Browser driver container, Playwright execution, console live view.
- PostgreSQL tests, Go tests and console typecheck/test/build on `0276f1c9`.
- No end-to-end live `ActionBroker` + policy + `proof.harness` + evidence store
  + `record_proof` run on `0276f1c9`; tool tests mock `run_sandboxed`, and the
  positive oracle tests execute `_HARNESS_SCRIPT` directly against the loopback
  lab.
- No mutation beyond the reproduced `validate_oracle_evidence` check and the
  existing test suite was attempted.

## 4. Verdict

NO FURTHER REQUIRED CHANGES
