# V3 Wave 2 — Round 2 Findings Fix Record

Date: 2027-01-01. Scope: fixes for the fresh round-2 reviews on pushed head
`22186a82fcf01563c26262cf0fbb716a2e91fcac` on `freebuff/production-roadmap`
(tree `4ac4c6163695cc31a0a930955f455741c6061f11`, equal to local `3283e267`):

- `docs/reviews/v3-wave-2-round-2-security.md` — `CHANGES REQUIRED`
- `docs/reviews/v3-wave-2-round-2-assurance.md` — `CHANGES REQUIRED`
- `docs/reviews/v3-wave-2-round-2-product.md` — `CHANGES REQUIRED`

Round-2 Security, Correctness & Assurance and Product & Provenance critics ran
as fresh independent agents on the exact pushed head. CI run `53135901640`
(all 11 jobs; corrected from an earlier "12 jobs" wording) and Security run
`53135901648` passed on that head. All High and Medium findings below were
fixed in the local tree after `22186a82`.

**Update 2027-01-01:** the fixed tree was pushed as head `429d044e` (tree
`d735512e`, local `e53ea7e2`); CI run `53142113525` (all 11 jobs) and Security
run `53142113545` passed. Round-3 and round-4 critics then ran; see
`docs/reviews/v3-wave-2-round-3-*.md` and `v3-wave-2-round-4-*.md`.

## Fixes applied

### Security critic

- **S2R2-1 (High) privileged IDOR requester accepted:** added the pinned
  non-privileged principal set `IDOR_PRINCIPALS = {alice, bob, carol}` in
  `aegis/proof_harnesses.py`. `_proof_harness_tool` rejects `admin` and unknown
  names for `owner`, `requester` and `equal_privilege` with
  `MALFORMED_ACTION`. `validate_oracle_evidence` rejects any owner, requester
  or `cross_object_owner` outside that set. Added negative tests for admin
  requester/owner/cross-owner and unknown principals at both the contract and
  tool layers; the valid alice/bob/carol fixture still verifies.
- **S2R2-2 (Medium) parser facts leaked secrets:** Nuclei `template_id` and
  Semgrep `rule_id` facts now pass through `_redact` with their existing length
  caps in `aegis/tool_parsers.py`. Added tests with a secret in
  `template-id` and `check_id` asserting it is absent from the serialized
  parsed document; facts contain `[REDACTED]`.
- **S2R2-3 (Medium) trusted binding omitted IDOR `private_url` and SSRF
  `events_url` controls:** `IDOR_ORACLE_FIELDS` now includes `private_url` and
  `own_object_id`; `SSRF_ORACLE_FIELDS` includes `callback_url` and
  `events_url`. The harness script emits them, so they are covered by the
  payload and `_observable_digest`. `validate_oracle_evidence` checks loopback
  origin, lab paths and distinct object paths; `_validate_impact_binding`
  checks same loopback origin, distinct `/lab/objects/` paths for the IDOR
  target, control and private objects, `own_object_id == control object id`,
  and exact `/lab/ssrf/fetch`, `/lab/ssrf/callback` and `/lab/ssrf/events`
  paths plus `callback_url == control_url`. The tool enforces the same paths.
  Added negative tests for missing/mutated/wrong-origin/wrong-path URL fields;
  positive fixture paths still verify.
- **S2R2-4 (Medium) normal browser action swallowed audit failure:**
  `SessionManager.browser()` now raises
  `ToolError("AUDIT_WRITE_FAILED", ...)` when the `browser_events` write fails,
  instead of `except Exception: pass`. Added a fault-injected store test
  asserting the error surfaces and no extra event is written.

### Correctness & Assurance critic

- **AS2R2-1 (High) fixture pin was caller-asserted:** for `IMPACT_HARNESSES`,
  `_proof_harness_tool` now calls `lab_app_info(root)` from
  `aegis.tools_active` on the resolved asset root, measures the real
  `app.py` SHA-256, requires it to equal `PINNED_LAB_SHA256` and the caller
  `source_sha256`, and stores the measured hash in the payload/digest. A
  missing or non-pinned asset root fails closed with `PROOF_FIXTURE_UNPINNED`
  before the sandbox runs. Tool tests now use a real pinned lab `app.py`
  fixture; added a non-pinned asset-root test asserting the error and that
  `run_sandboxed` is not called.
- **AS2R2-2 (Medium) SSRF `events_url` path and callback/events binding:**
  covered by the S2R2-3 changes: exact lab paths, same-origin checks, payload,
  evidence and observable-digest binding, with negative tests for a wrong
  events path and missing/mutated callback/events fields.
- **AS2R2-3 (Medium) IDOR `private_url` distinctness and own-object identity:**
  covered by the S2R2-3 changes: `private_url` must be a distinct same-origin
  `/lab/objects/` path (not the target or the control object),
  `own_object_id` must match the control object and differ from the target,
  and both fields are in the oracle evidence, contract payload and digest.
  Added negative tests for equal/missing/wrong paths and own object; the
  script also requires the own response object id to equal the control path id.

### Product & Provenance critic

- **PR2R2-1 (High) stale README proof-boundary claims:** `README.md` now
  describes all three impact paths consistently (`proof.lab_demo`,
  `idor_two_account`, `ssrf_callback`) with their pinned-fixture, measured-hash,
  same-origin/path, non-privileged-principal, zero-baseline and
  two-action/two-actor/two-strong-approval requirements, and states that only
  the browser-execution impact oracle remains deferred to V3-04. The stale
  "currently requires pinned `proof.lab_demo`" and "two-identity IDOR impact
  oracles are deferred" sentences were removed.
- **PR2R2-2 (Medium) stale push/CI/pin provenance:** `README.md`,
  `docs/ROADMAP_V3.md` §5, `docs/EXPERTS_V3.md` §5 and
  `docs/reviews/v3-wave-2-round-1-fixes.md` now record pushed head `22186a82`
  (tree `4ac4c616`, local `3283e267`), CI run `53135901640`, Security run
  `53135901648`, the `cryptography==51.0.1` pin and the Trivy failure on the
  earlier `44.0.0` pin on intermediate head `08aa0aeb`. They keep Wave 2
  partial/not closed and stated that the round-2 fixes were local after
  `22186a82`; those fixes were later pushed as head `429d044e` with CI run
  `53142113525` and Security run `53142113545` passing.
- **PR2R2-3 (Low) local test wording:** `README.md` now separates the pre-fix
  local full-suite run (`68bf7b7d`, 1196 tests OK, 15 skipped) from post-fix
  focused local suites and the CI full-suite evidence on `22186a82`.

## Round-2 Low notes not required for closure

- S2R2-5 (carried AS2-3): CONNECT success receipt is still written before the
  TLS handshake; no terminal failed-handshake receipt yet.
- S2R2-6: persistent-session footer delimiter is still visible to the command
  in the same shell; persisted values remain redacted and capped.
- AS2R2 L1: module docstring still says four requests while
  `MAX_HARNESS_REQUESTS = 5` and the SSRF script makes five.
- AS2R2 L3: `asset` is not in `_observable_digest`; `record_proof` separately
  checks it against the finding asset.

## Tests and checks run on the fixed local tree

- Focused round-2 suites:
  `tests.test_proof_classes tests.test_proof_harness tests.test_proof_semantics
  tests.test_proof_plugins tests.test_proof tests.test_tool_parsers
  tests.test_browser tests.test_sessions tests.test_tool_manifests` ->
  `Ran 143 tests ... OK`.
- Full Python suite: `python3 -m unittest discover -s tests -t .` ->
  `Ran 1203 tests in 190.225s`, `OK (skipped=15)`.
- Round-2 critic suites had previously passed `237` tests (Security) and `229`
  tests (Assurance) on `22186a82`, with native crypto and positive TLS MITM
  skipped.

## Not verified here

- Native `cryptography` paths (production native signing/AEAD and positive
  CONNECT TLS handshake) remain skipped in this VM.
- Docker/Compose/Kind/Playwright/PostgreSQL/Go/console jobs were not re-run
  locally for the round-2 fixes; they passed in CI on `22186a82` before these
  fixes and in CI run `53142113525` (all 11 jobs) on pushed head `429d044e`.
  Security run `53142113545` passed on `429d044e`.
- Real Nuclei/sqlmap/Semgrep/nmap binaries and the Semgrep draft rule pack
  were not executed; parser tests use golden/fake outputs.
- Browser driver container, console live view, live LLM/GitHub/Neo4j adapters.
- An end-to-end `ActionBroker` + policy + `proof.harness` + evidence store +
  `record_proof` run against a live loopback lab was not run locally; proof
  tests still mock `run_sandboxed` for tool paths and run `_HARNESS_SCRIPT`
  directly against the loopback lab.
- Wave 2 is not closed: round-3 and round-4 critics ran (see the round-4
  records); a fresh Product re-review after the round-4 doc fix has not run.
