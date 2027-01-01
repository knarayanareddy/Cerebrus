# V3 Wave 2 — Round 3 Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent security architecture critic.
Scope: fixed local Wave 2 commit
`0276f1c91e84e46fbd90a45e1910558653bfe4a6` (tree `442866a7`) on branch
`freebuff/186f5358ba4d2835c4843a04`, which is after pushed head
`22186a82fcf01563c26262cf0fbb716a2e91fcac` (tree `4ac4c616`, equal to local
`3283e267`) and over base `9e82b147`; Wave 2 items V3-03, V3-04, V3-05,
V3-06. Reviewer did not implement this wave or its fixes.

The reviewer checked whether the round-2 High/Medium Security findings
(S2R2-1..S2R2-4) and the corresponding Assurance findings (AS2R2-1..AS2R2-3)
hold in the fixed tree, and looked for new required changes. Reported facts:
pushed head `22186a82` passed CI run `53135901640` and Security run
`53135901648`; local commit `0276f1c9` is not pushed or CI-run; the full local
suite on `0276f1c9` was reported as 1203 tests OK (15 skipped). The reviewer
reran the focused Wave 2 suites and inspection commands below.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Trust boundaries and policy gating | 8/10 | Harnesses stay behind R3/strong approvals/loopback scope; measured asset-root pin is now required before the sandbox runs. |
| Proof semantics (`proof.harness` impact) | 8/10 | Admin/unknown principals are rejected in tool and verifier; private/control/events URLs and own-object identity are bound into evidence, contract and digest. |
| Crypto defaults | 8/10 | Production mode fails closed and reports unavailable native crypto honestly; native paths remain unverified here. |
| Sandbox / runtime isolation | 7/10 | Production mode forces seccomp and forbids fallback; VM seccomp tests pass. Rootless/gVisor/AppArmor/SELinux and image runtime remain unverified. |
| Proxy / egress / TLS MITM | 7/10 | Inner requests re-check egress/authority/redirects; CONNECT still writes a success receipt before the TLS handshake (carried Low note). |
| Sessions and auth hand-off | 7/10 | Operator takeover blocks agent actions; normal browser actions now surface `AUDIT_WRITE_FAILED`; partial session state persists before the event write fails (Low note). |
| Tool parsers / static analysis | 8/10 | Nuclei `template_id` and Semgrep `rule_id` facts are redacted with caps; findings/locations/facts remain `OBSERVED` and coverage stays incomplete on failure. |
| Secrets and redaction | 8/10 | Session env/state and parser findings/facts are redacted; no new secret path found in the round-2 changes. |
| Test coverage of security properties | 8/10 | 143 focused tests pass (2 skipped); negative tests cover admin/unknown principals, unpinned asset root, missing/wrong URL bindings, parser secret facts and browser audit failure. |

## 2. Findings

### S2R3-1 — Low — Direct `validate_oracle_evidence` call does not reject `private_url` equal to `own_object_id`

- **Where:** `aegis/proof_harnesses.py:522-575` (IDOR branch of
  `validate_oracle_evidence`), compared with `_validate_impact_binding`
  (`aegis/proof_harnesses.py:512-523`).
- **Evidence:** `validate_oracle_evidence` checks that `private_url` has a
  `/lab/objects/` path whose id is not the target `object_id`, and that
  `own_object_id` differs from `object_id`, but it does not compare the private
  path id with `own_object_id`. A direct call with
  `private_url = http://127.0.0.1:8080/lab/objects/obj-bob-1` and
  `own_object_id = obj-bob-1` can pass that one function. The trusted contract
  and verifier paths call `_validate_impact_binding` after it, which rejects
  this case (`PROOF_ORACLE_EVIDENCE_INVALID`); a crafted contract was rejected
  in the reviewer's probe.
- **Why it matters:** Defense-in-depth only. There is no bypass through
  `build_harness_contract`, `verify_harness_payload` or
  `FindingService.record_proof`, but a future caller of the exported helper
  alone would get a weaker check than the function name suggests.
- **Required fix (optional Low):** Add the `private_path != own_object_id`
  check inside `validate_oracle_evidence` as well. Not required for closure.
- **Acceptance check:** A direct call with private path equal to own object id
  returns `PROOF_ORACLE_EVIDENCE_INVALID`; the trusted pair still verifies.

### S2R3-2 — Low — Browser audit-write failure raises after the session/evidence writes

- **Where:** `aegis/sessions.py:683-735` (`browser()` persists `_put_doc` and
  `_record_evidence` before writing `browser_events`).
- **Evidence:** The round-2 fix now raises `ToolError("AUDIT_WRITE_FAILED", ...)`
  when the `browser_events` write fails and the fault-injected test passes.
  The earlier session chunk update and evidence artifact are already written
  at that point, so a failed action leaves a completed-looking session chunk
  and evidence record even though no browser event exists.
- **Why it matters:** Minor audit-consistency gap (AGENTS rule 3 is met because
  the action fails and no success is returned). The operator takeover/hand-back
  path writes the event before the state update; the browser path could be
  reordered similarly if stricter atomicity is wanted.
- **Required fix (optional Low):** Reorder or compensate so a failed event
  write does not leave a completed chunk/evidence record, or record a durable
  audit-gap marker. Not required for closure.
- **Acceptance check:** Fault-injected event failure surfaces
  `AUDIT_WRITE_FAILED` and leaves no completed chunk/evidence without an event.

### S2R3-3 — Low — Residual proof-oracle and carried Low notes

- **Where:** `aegis/proof_harnesses.py:1290-1310` (`lab_app_info(root)` plus
  the supplied loopback URL), `aegis/proxy.py:669-678,868-887`,
  `aegis/sessions.py:422-496`, `aegis/proof_harnesses.py:28-29`.
- **Evidence:** The measured hash now verifies that the asset root contains the
  pinned `labs/vulnerable_app/app.py` (the round-2 AS2R2-1 acceptance fix). It
  does not cryptographically attest that the HTTP server at the loopback URL
  runs that source; a pinned source copy plus a different loopback server is
  still accepted by design. The carried Low notes remain: CONNECT success
  receipt before the TLS handshake, same-shell footer delimiter visible to the
  command, and the request-cap docstring saying four while
  `MAX_HARNESS_REQUESTS = 5`.
- **Why it matters:** These are documented residual caps/optional notes, not
  new proof bypasses beyond the round-2 accepted asset-root design.
- **Required fix (optional Low):** Consider attesting the fixture process
  (for example by starting it from the pinned source or querying a fixture
  identity endpoint) in a later wave; keep the caps documented.
- **Acceptance check:** None required for Wave 2 closure; documentation keeps
  the cap explicit.

## 3. What was NOT verified

- Focused suites run by this reviewer:
  `tests.test_proof_classes tests.test_proof_harness
  tests.test_proof_semantics tests.test_proof_plugins tests.test_proof
  tests.test_tool_parsers tests.test_browser tests.test_sessions
  tests.test_tool_manifests` -> `Ran 143 tests ... OK` (2 skipped: native
  crypto and positive TLS MITM without `cryptography`).
- Full Python suite on `0276f1c9` was not rerun by this reviewer; 1203 tests
  OK (15 skipped) is reported by the orchestrator.
- Native `cryptography` paths: production native signing/AEAD and positive
  CONNECT TLS MITM handshake/certificate generation.
- Docker/Compose/Kind image builds and scans, worker/proxy runtime, Kubernetes
  seccomp enforcement, rootless Podman/gVisor, AppArmor/SELinux.
- Real Nuclei/sqlmap/Semgrep/nmap binaries; parser tests use golden/fake
  outputs. The Semgrep taint draft rule pack was not executed.
- Browser driver container, Playwright execution, console live view.
- PostgreSQL/CI jobs locally; pushed head `22186a82` CI/Security results were
  reported facts, not re-fetched by this reviewer.
- The fixed local tree `0276f1c9` is not pushed or CI-run at review time.

## 4. Verdict

NO FURTHER REQUIRED CHANGES
