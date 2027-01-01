# V3 Wave 2 — Round 2 Correctness & Assurance Review

Date: 2027-01-01. Reviewer: fresh independent correctness/assurance critic. Scope:
exact pushed head `22186a82fcf01563c26262cf0fbb716a2e91fcac` on
`freebuff/production-roadmap`; its tree
`4ac4c6163695cc31a0a930955f455741c6061f11` equals local HEAD
`3283e267826e14e82c7c506518f45c7832b6b46d` (items V3-03, V3-04, V3-05,
V3-06 of `docs/ROADMAP_V3.md`). Round-1 fixes are in `e0c8162b`; the final
commit pins `cryptography==51.0.1` in the worker and proxy images. Recorded
head CI run `53135901640` and Security run `53135901648` passed; this reviewer
did not re-run remote CI. The reviewer did not implement this wave.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Evidence chain and proof levels | 6/10 | Trusted-layer origin, path and hash checks were added, but the "pinned lab fixture hash" is only a caller-supplied constant, not measured from the asset/fixture (AS2R2-1). |
| Impact-oracle binding and oracle evidence | 6/10 | IDOR and SSRF check same-origin URLs at execution, but SSRF `events_url` and IDOR `private_url`/own-object identity are not bound into the verified payload or evidence (AS2R2-2, AS2R2-3). |
| Truncation and coverage propagation | 8/10 | `ToolContext.run_id` and broker objective lookup put parser coverage under the active run; focused run-id coverage tests pass. Full runner manifest/exit integration was not exercised here. |
| Sessions, persistence and handoff | 8/10 | Round-1 redaction/footer/audit-write fixes are present and their focused tests pass; caps remain labelled. |
| Crypto and runtime production modes | 7/10 | Final head pins `cryptography==51.0.1`; production fail-closed paths and sandbox tests run here, native crypto is skipped in this VM, and image scan results are CI facts not re-run here. |
| Proxy, tunnel framing and receipts | 7/10 | Round-1 framing/timeout fixes are in the tree and focused proxy tests pass; the positive TLS MITM handshake is skipped locally. |
| Tool parsers, taint and autofix gates | 7/10 | Redaction, truncation/coverage and nmap count fixes hold in code and focused tests; all parser fixtures are golden/fake outputs, not real tool binaries. |
| Tests and fake-vs-live honesty | 6/10 | 229 focused tests pass, but the impact-oracle tool tests mock the sandbox and use a non-pinned dummy asset root, masking AS2R2-1. |
| Fix record vs code | 7/10 | Round-1 fixes mostly match the code; the fix record is stale on the image pin and push/CI state (Low note). |

## 2. Findings

### AS2R2-1 — High — Impact-oracle fixture pin is caller-asserted and never matched to the asset/lab fixture

- **Where:** `aegis/proof_harnesses.py:1168-1175` (`_proof_harness_tool` checks
  only `params["source_sha256"] != PINNED_LAB_SHA256`),
  `aegis/proof_harnesses.py:469-475` (`_validate_impact_binding` checks only
  the payload string against the same public constant),
  `aegis/proof_harnesses.py:79-81` (`PINNED_LAB_SHA256`), compared with the
  real fixture check in `aegis/tools_active.py:362` (`actual_sha256` computed
  from the lab source). `aegis/proof_harnesses.py:1168-1175` never reads or
  hashes `labs/vulnerable_app/app.py` or the asset root.
- **Evidence:** `PINNED_LAB_SHA256` is the SHA-256 of
  `labs/vulnerable_app/app.py`, but the harness accepts any loopback HTTP
  service on the expected paths as long as the caller supplies the public
  hex constant. Reproduced with the same fixture construction as
  `tests/test_proof_classes.py:541-542` (asset root `app.py` contains
  `print('x')`, hash `96dd2db88b7dc8e28cabe68d8e766dde83570e8050ca995a1af38b609cec8395`,
  not `c8ac3613...`): `registry.execute(PROOF_HARNESS_TOOL, ctx, {...})` with
  a mocked sandbox result returned `impact_demonstrated=True`,
  `proof_level=IMPACT_DEMONSTRATED`, and `verify_harness_payload(out)` returned
  `(True, '')`. `tests/test_proof_classes.py:681-710` uses that dummy asset
  root and passes. The positive `_HARNESS_SCRIPT` test runs the script directly
  against the lab fixture, not through the tool with a pinned asset.
- **Why it matters:** The S2-1 required fix asked for a pinned loopback fixture
  hash that also matches the asset lab hash. Right now any loopback server that
  returns the expected JSON (`{"owner": "alice", "object_id": "obj-alice-1"}`
  at `/lab/objects/...`, or the callback hit counter at `/lab/ssrf/...`) can be
  used with the public constant to produce a verified `IMPACT_DEMONSTRATED`
  proof. This is the same false-proof class S2-1/S2-2 were meant to close:
  an approved action can point at a mock loopback service and still upgrade a
  finding above `REPRODUCED`. The claim that the impact oracle runs "on the
  pinned loopback lab" is not enforced by the tool or the trusted layer.
- **Required fix:** For `IMPACT_HARNESSES`, verify the actual fixture source
  hash rather than only comparing a caller string. Reuse the
  `proof.lab_demo` approach (`aegis/tools_active.py:329-370`): resolve a
  trusted lab source/fixture path (or require the asset root to contain the
  pinned lab source), compute its SHA-256, require it equals
  `PINNED_LAB_SHA256`, and store that computed hash in the payload/digest.
  Alternatively make the impact harness start a fresh pinned fixture process
  itself instead of trusting an arbitrary URL. Fail closed with
  `PROOF_FIXTURE_UNPINNED`/`LAB_ONLY_TARGET` when the asset cannot be verified.
  Update the tool tests to use a pinned lab asset root and add negative tests
  where a non-pinned asset root or a mock loopback JSON server is rejected.
- **Acceptance check:** A loopback JSON server that mimics the oracle responses
  with a non-pinned asset root cannot reach verified `IMPACT_DEMONSTRATED`
  through `proof.harness`/`record_proof`; the genuine pinned lab fixture still
  produces a verified two-action proof.

### AS2R2-2 — Medium — SSRF oracle does not bind `events_url` path or callback/events URLs into the verified evidence

- **Where:** `aegis/proof_harnesses.py:1142-1165` checks only that
  `callback_url` and `events_url` are loopback, in scope and share the base
  origin; it does not require `events_url` to be `/lab/ssrf/events`.
  `aegis/proof_harnesses.py:499-501` (`_validate_impact_binding`) checks only
  the `url` path `/lab/ssrf/fetch` and the `control_url` (= `callback_url`)
  path `/lab/ssrf/callback`; it never sees `events_url`.
  `aegis/proof_harnesses.py:72-79` (`SSRF_ORACLE_FIELDS`) has no
  `callback_url`/`events_url` fields, and `_observable_digest`
  (`aegis/proof_harnesses.py:405-446`) hashes only the fields in
  `oracle_evidence`, so the callback/events URLs are not in the digest.
- **Evidence:** Reproduced with `registry.execute(PROOF_HARNESS_TOOL, ...)`
  and a mocked sandbox result: `events_url` set to
  `http://127.0.0.1:8080/anything-else` (same origin, not the lab events
  path) was accepted and returned `impact_demonstrated=True`,
  `proof_level=IMPACT_DEMONSTRATED`, `verify_harness_payload(out) == (True, '')`.
  The payload keys contain `url` and `control_url` but no callback or events
  URL. `tests/test_proof_classes.py:667-679` tests only non-loopback callback,
  empty `source_sha256` and mismatched callback origin; it has no negative test
  for a wrong `events_url` path or missing callback/events URL binding.
- **Why it matters:** S2-2's required fix explicitly said to bind
  `callback_url` and `events_url` to the same pinned lab origin and fixture
  hash and to include the callback URL in validated oracle evidence and the
  digest. Today a same-origin non-lab events endpoint can stand in for the
  lab recorder; the verifier cannot tell which callback/events endpoint
  produced the counters. This is the "unrelated loopback events endpoint"
  acceptance case, narrowed to the same origin. The two-impact-action check
  still needs two actions/actors, but the evidence provenance is incomplete.
- **Required fix:** In `_proof_harness_tool`, require
  `events_url.path == "/lab/ssrf/events"` (and the already required
  `/lab/ssrf/callback` path) and reject other same-origin paths. Include
  `callback_url` and `events_url` (or at least their validated paths) in the
  oracle evidence/contract and `_observable_digest`, and validate them in
  `_validate_impact_binding`/`validate_oracle_evidence` for payloads. Add
  negative tests for a wrong `events_url` path and for payloads that omit or
  mutate the callback/events URL binding.
- **Acceptance check:** A same-origin events path other than
  `/lab/ssrf/events` is rejected before the sandbox runs and cannot verify;
  payloads lacking matching callback/events URL binding fail verification; the
  pinned lab SSRF positive path still verifies.

### AS2R2-3 — Medium — IDOR oracle does not bind `private_url` distinctness or own-object id into the trusted payload

- **Where:** `aegis/proof_harnesses.py:1150-1157` checks only that
  `private_url.path.startswith("/lab/objects/")`; it does not require
  `private_url` to differ from the target object or control object. The
  contract builder and verifier (`aegis/proof_harnesses.py:566-694`,
  `698-803`) take no `private_url` or `own_object_id` field, and
  `IDOR_ORACLE_FIELDS` (`aegis/proof_harnesses.py:62-72`) contains neither.
  `_validate_impact_binding` (`aegis/proof_harnesses.py:490-498`) validates
  only `url`/`control_url` paths and the target `object_id`.
- **Evidence:** Code inspection showed `private_url` equal to the target URL
  passes the `startswith("/lab/objects/")` check; the execution script checks
  `own_object != object_id` and sends `private_url` requests, but the
  `oracle_evidence` emitted (`aegis/proof_harnesses.py:982-995`) has no
  `private_url`, control object id or `own_object_id`. `build_harness_contract`
  and `verify_harness_payload` therefore verify a payload whose
  `equal_privilege_denied_status=403` and `unauthenticated_status=401` are
  unattached to any validated negative-control URL; any payload with those
  status fields and the pinned constant verifies. `tests/test_proof_classes.py:642-661`
  has no case where `private_url` equals the target or control path.
- **Why it matters:** S2-1 required `url`, `control_url` and `private_url` to
  share one loopback origin with distinct lab object paths, and to validate
  object-id equality and principal checks in `validate_oracle_evidence` and
  the observable digest. The current trusted payload does not bind the
  negative-control target or the own object returned by the control request.
  An action can use the target or control object as `private_url` (or omit it
  from the evidence entirely) and still obtain verified `IMPACT_DEMONSTRATED`.
  The tool-level origin check is useful, but the evidence artifact cannot show
  that the equal-privilege unauthenticated controls addressed a distinct
  object.
- **Required fix:** Require `private_url` to use `/lab/objects/<id>` where
  `<id>` is distinct from the target `object_id` and from `control_url`'s
  object id, and bound to the same origin. Add `own_object_id` and
  `private_url` (or its validated object id/path) to the IDOR oracle evidence
  fields, contract builder, trusted binding check and observable digest.
  Validate equality/distinctness and principal fields in
  `validate_oracle_evidence`/`_validate_impact_binding`. Add negative tests for
  `private_url` equal to target/control, wrong origin/path, and payloads
  missing or mutating the own-object/private-URL binding.
- **Acceptance check:** IDOR payloads without matching distinct
  `private_url`/control-object/own-object evidence cannot verify or reach
  `IMPACT_DEMONSTRATED`; the valid two-account lab fixture still verifies.

## 3. Optional Low notes

- **L1 — Harness request-cap documentation mismatch:** module docstring
  (`aegis/proof_harnesses.py:28-29`) says harnesses "cap requests at four",
  but `MAX_HARNESS_REQUESTS = 5` (`aegis/proof_harnesses.py:108`) and the SSRF
  script makes five requests (`tests/test_proof_classes.py:224-226`). The code
  limit and test agree; the docstring is stale. Change the docstring or lower
  the SSRF oracle to four requests.
- **L2 — Stale fix record:** `docs/reviews/v3-wave-2-round-1-fixes.md:104`
  still states the worker pins `cryptography==44.0.0` and the same file says
  Wave 2 is not pushed and not CI-verified. The actual head pins
  `cryptography==51.0.1`, and the supplied head CI/Security runs passed. Update
  the round-1 fix record to match the final commit and evidence.
- **L3 — `asset` is not in the observable digest:** `_observable_digest`
  (`aegis/proof_harnesses.py:405-446`) does not include `asset`, and
  `verify_harness_payload` does not check it. `record_proof` separately checks
  `payload["asset"] == finding.asset` (`aegis/findings.py:827-828`), so this is
  not a proof-upgrade bypass, but a standalone verifier can accept a payload
  with a mutated `asset`. Add `asset` to the digest or check it in
  `verify_harness_payload`.

## 4. What was NOT verified

- Full Python suite on the pushed tree was not run by this reviewer. Focused
  suite run: `tests.test_proof_classes tests.test_proof_harness
  tests.test_proof_semantics tests.test_proof_plugins tests.test_tool_parsers
  tests.test_tool_manifests tests.test_static_analysis tests.test_proxy
  tests.test_sessions tests.test_browser tests.test_v3_runtime_hardening
  tests.test_crypto tests.test_sandbox tests.test_benchmark_schema` →
  `Ran 229 tests`, `OK (skipped=2)`.
- Native `cryptography` paths: production signing/AEAD, positive CONNECT TLS
  MITM handshake and certificate generation are skipped in this VM.
- Remote CI/Security runs were not re-executed here; run IDs
  `53135901640` and `53135901648` are supplied head evidence only.
- Docker/Compose/Kind image builds, worker/proxy containers in production mode,
  Kubernetes seccomp enforcement, rootless/gVisor/AppArmor/SELinux.
- Real Nuclei, sqlmap, Semgrep and nmap binaries/tool images; all parser tests
  use golden/fake outputs. The local Semgrep taint rule pack was not executed.
- Browser driver container, Playwright session execution, console live view.
- PostgreSQL tests, Go tests and console typecheck/test/build were not run by
  this reviewer.
- No end-to-end `ActionBroker` + policy + `proof.harness` + evidence store +
  `record_proof` run against a live loopback lab was observed; the positive
  oracle tests execute `_HARNESS_SCRIPT` directly, while tool tests mock
  `run_sandboxed`.

## 5. Verdict

CHANGES REQUIRED
