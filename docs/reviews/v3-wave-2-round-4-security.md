# V3 Wave 2 — Round 4 Security Architecture Review

Date: 2027-01-01. Reviewer: fresh independent security architecture critic.
Scope: exact pushed Wave 2 head
`429d044e234ff31ccbf6ff33905bc0231348c97a` on `freebuff/production-roadmap`
(tree `d735512e71b35548dbe7efe4ab40a0896d6a5351`, equal to local HEAD
`e53ea7e2e265c2b8dbe058ac6da14416eace8e6e`) over base `9e82b147`; Wave 2
items V3-03, V3-04, V3-05, V3-06. Reviewer did not implement this wave or its
fixes.

The reviewer checked the round-3 records (`v3-wave-2-round-3-security.md`,
`v3-wave-2-round-3-assurance.md`, `v3-wave-2-round-3-product.md`,
`v3-wave-2-round-3-fixes.md`) and inspected the fixed code and tests. Reported
facts: CI run `53142113525` and Security run `53142113545` passed on pushed
head `429d044e`; full local Python suite on prior fixed commit `0276f1c9` ran
1203 tests OK (skipped=15). The reviewer reran the focused suites below.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Trust boundaries and policy gating | 8/10 | Harnesses remain behind R3/strong approvals and loopback scope; impact harnesses require the measured asset-root fixture hash before the sandbox runs. |
| Proof semantics (`proof.harness` impact) | 8/10 | Non-privileged fixture principals only; private/control/events URLs and own-object identity are checked in the oracle evidence, trusted binding and observable digest. |
| Crypto defaults | 8/10 | Production mode fails closed without native `cryptography` and reports unavailable labels honestly; native paths remain unverified here. |
| Sandbox / runtime isolation | 7/10 | Production mode forces seccomp and forbids the insecure fallback; VM seccomp tests pass. Rootless/gVisor/AppArmor/SELinux and image runtime remain unverified. |
| Proxy / egress / TLS MITM | 7/10 | Inner requests re-check authority, Host, egress, method and redirects; CONNECT still writes a success receipt before the TLS handshake (carried Low note). |
| Sessions and auth hand-off | 7/10 | Operator takeover blocks agent actions; normal browser actions surface `AUDIT_WRITE_FAILED`; session/evidence writes still happen before the browser event write fails (Low note). |
| Tool parsers / static analysis | 8/10 | Nuclei/sqlmap/Semgrep/nmap facts, findings and locations are redacted and capped; findings stay `OBSERVED` and failures mark coverage incomplete. |
| Secrets and redaction | 8/10 | Session env/state and parser outputs are redacted; no new unredacted secret path found in the reviewed tree. |
| Test coverage of security properties | 8/10 | Focused suites run by this reviewer: 241 tests OK (skipped=2); negative tests cover privileged principals, unpinned asset root, URL binding, parser secret facts and browser audit failure. |

## 2. Findings

### S2R4-1 — Low — Direct `validate_oracle_evidence` call does not reject `private_url` equal to `own_object_id`

- **Where:** `aegis/proof_harnesses.py:567-570` (`validate_oracle_evidence`
  checks that the private path id differs from `object_id`), compared with
  `_validate_impact_binding` (`aegis/proof_harnesses.py:505-511`), which also
  requires it to differ from `own_object_id`.
- **Evidence:** A direct call to `validate_oracle_evidence` with
  `private_url` and `own_object_id` pointing at the same non-target object can
  pass that helper alone. The trusted contract builder and verifier call
  `_validate_impact_binding` after it and reject the case with
  `PROOF_ORACLE_EVIDENCE_INVALID`.
- **Why it matters:** Defense-in-depth only; no bypass exists through
  `build_harness_contract`, `verify_harness_payload` or
  `FindingService.record_proof`.
- **Required fix (optional Low):** Also check
  `private_path != own_object_id` inside `validate_oracle_evidence`. Not
  required for closure.
- **Acceptance check:** A direct helper call with private path equal to own
  object id returns `PROOF_ORACLE_EVIDENCE_INVALID`; the valid trusted pair
  still verifies.

### S2R4-2 — Low — Carried Low notes: browser audit ordering, CONNECT receipt, footer delimiter and fixture-server attestation

- **Where:** `aegis/sessions.py:683-735` (`_put_doc` and `_record_evidence`
  precede the `browser_events` write), `aegis/proxy.py:669-678,868-887`
  (CONNECT success receipt before TLS handshake), `aegis/sessions.py:422-496`
  (same-shell footer delimiter), `aegis/proof_harnesses.py:1266-1275` and
  `aegis/proof_harnesses.py:28-29` (measured asset-root pin does not
  cryptographically attest the loopback HTTP server process; request-cap
  docstring says four while `MAX_HARNESS_REQUESTS = 5`).
- **Evidence:** Code inspection confirms the round-2/round-3 fixes hold; these
  are the same residual Low notes recorded in the round-3 Security and
  Assurance records.
- **Why it matters:** Minor audit/evidence consistency and documentation gaps,
  not authorization bypasses. The documented caps remain explicit.
- **Required fix (optional Low):** Reorder browser event persistence or write a
  durable audit-gap marker; emit a terminal handshake-failed CONNECT receipt;
  document/attest the fixture server process in a later wave; align the
  docstring request cap. None required for Wave 2 closure.
- **Acceptance check:** None required for closure; caps stay documented.

## 3. What was NOT verified

- Focused suites run by this reviewer:
  `tests.test_proof_classes tests.test_proof_harness
  tests.test_proof_semantics tests.test_proof_plugins tests.test_tools_active
  tests.test_tool_parsers tests.test_tool_manifests
  tests.test_static_analysis tests.test_v3_runtime_hardening
  tests.test_crypto tests.test_sandbox tests.test_proxy
  tests.test_sessions tests.test_browser tests.test_benchmark_schema` ->
  `Ran 241 tests in 36.996s`, `OK (skipped=2)`.
- Native `cryptography` paths: production native signing/AEAD and positive
  CONNECT TLS MITM handshake/certificate generation (skipped without the
  package).
- Docker/Compose/Kind image builds and scans, worker/proxy runtime, Kubernetes
  seccomp enforcement, rootless Podman/gVisor, AppArmor/SELinux.
- Real Nuclei/sqlmap/Semgrep/nmap binaries; parser tests use golden/fake
  outputs. The Semgrep taint draft rule pack was not executed.
- Browser driver container, Playwright execution, console live view.
- PostgreSQL/CI jobs locally; CI `53142113525` and Security `53142113545`
  results on pushed head `429d044e` were reported facts, not re-fetched by
  this reviewer.
- No mutation/false-proof attempt beyond the code and test inspection above.

## 4. Verdict

NO FURTHER REQUIRED CHANGES
