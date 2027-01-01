# V3 Wave 2 — Round 1 Security Findings Fix Record

Date: 2026-12-31. Scope: fixes for `docs/reviews/v3-wave-2-round-1-security.md`
(S2-1..S2-8) on the local Wave 2 working tree over `9e82b147`.

## Fixes applied

- **S2-1 (High) IDOR oracle binding:** `idor_two_account` impact oracle now
  requires `source_sha256 == PINNED_LAB_SHA256` (same value as
  `aegis.tools_active.LAB_APP_SHA256`, asserted by test), requires an explicit
  `object_id`, requires `url`/`control_url`/`private_url` on one loopback origin
  with distinct lab object paths, and binds the response `object_id` and
  `origin` into `oracle_evidence` and the observable digest.
  `validate_oracle_evidence` validates `object_id` and `origin`. False-proof
  tests cover unpinned fixture, mismatched `object_id` and mismatched origin.
- **S2-2 (High) SSRF oracle binding:** `ssrf_callback` now reads the callback
  ledger before the fetch (baseline `callback_hits_before == 0`), requires
  `callback_hits_after_fetch == before + 1`, then runs the negative control and
  requires `callback_hits_after_negative == callback_hits_after_fetch`. It
  requires the pinned fixture hash and one loopback origin across `url`,
  `callback_url` and `events_url`; `origin` and all counts are in evidence and
  the digest. Pre-seeded/gap evidence is rejected by validation and tests.
- **S2-3 (Medium) Persistent session env redaction:** persisted env values are
  redacted and length-capped through `_cap_text`, and state/env/prompt markers
  are parsed only after a per-run random footer delimiter emitted by the
  trusted wrapper. Spoofed markers in command output are stripped and ignored.
  Added secret-env and spoofed-marker tests.
- **S2-4 (Medium) Parser redaction:** `_finding` redacts all location string
  values; sqlmap/semgrep/nmap facts and location fields are redacted before
  output, including dedup inputs. Added URL-token/semgrep-path redaction tests.
- **S2-5 (Medium) Takeover/hand-back audit failure:** the `browser_events`
  write now happens before the session state update and raises
  `ToolError("AUDIT_WRITE_FAILED")` on failure; added a fault-injected store test.
- **S2-6 (Low) Operator control enforcement:** `browser()` refuses agent
  actions while `operator_control.state == "OPERATOR"` until `handback()`; added
  a test and docstrings.
- **S2-7 (Low) Tunnel hardening:** CONNECT/tunnel sockets get a 15 s timeout,
  incomplete header frames, header overflow, `Transfer-Encoding` and malformed
  `Content-Length` are rejected with 400/431, and `tunnel_host` is sanitized via
  `_safe_preview`. Not covered by a new dedicated socket test in this VM.
- **S2-8 (Low) Telemetry/robustness:** `crypto_info()` reports `unavailable`
  labels in production without native crypto; nmap parser rejects DTD/ENTITY
  declarations, catches non-numeric ports without raising, and marks coverage
  partial with `nmap:malformed_ports`. Added parser tests.

## Tests and checks

- Focused suites after fixes: `tests.test_proof_classes`,
  `tests.test_proof_harness`, `tests.test_proof_semantics`,
  `tests.test_proof_plugins`, `tests.test_tools_active`,
  `tests.test_tool_parsers`, `tests.test_tool_manifests`,
  `tests.test_static_analysis`, `tests.test_v3_runtime_hardening`,
  `tests.test_crypto`, `tests.test_sandbox`, `tests.test_proxy`,
  `tests.test_sessions`, `tests.test_browser`, `tests.test_benchmark_schema` —
  all pass after the parser assertion update.
- Benchmark golden expectations (`benchmarks/cases/local_lab.json`,
  `tests/test_benchmark_schema.py`) updated for the new `AEGIS-TAINT-*` rules
  from the default taint engine (full: 16 rules / 17 confirmed; source-only: 11
  rules / 12 confirmed). No assertions were weakened; counts now include the
  new true-positive rules.
- Full suite: `Ran 1196 tests ... FAILED (failures=1, skipped=15)` where the
  only failure was `test_clean_install_reproduces_blind_lab_result` because the
  release tarball is built from `git ls-files` and the two new modules
  (`aegis/taint_analysis.py`, `aegis/tool_parsers.py`) were untracked. After
  staging the new files, the focused release-artifact test passed.

## Round-1 Correctness & Assurance and Product findings (2027-01-01)

The missing round-1 critics ran on commit `68bf7b7d` and both returned
`CHANGES REQUIRED`:

- `docs/reviews/v3-wave-2-round-1-assurance.md` (AS2-1..AS2-5).
- `docs/reviews/v3-wave-2-round-1-product.md` (PR2-1..PR2-6).

Fixes applied in the follow-up local commit:

- **AS2-1 (High):** `ToolContext` gained optional `run_id`; the broker resolves
  it from the action's objective document; tool-parser coverage now records
  under the active run id (`tool:<name>` only when no run context exists).
  Added a run-id coverage test in `tests/test_tool_manifests.py`.
- **AS2-2 (Medium):** `verify_harness_payload` and `build_harness_contract`
  now enforce the pinned fixture hash, loopback origin shared by URLs and
  oracle evidence, and lab path/object binding for `IMPACT_HARNESSES`; the
  pinned hash is bound into the observable digest for impact harnesses. Added
  negative tests for missing/wrong hash, non-loopback origin, mismatched port,
  and path/object mismatch; the trusted-layer positive test now passes the pin.
- **AS2-4 (Low):** nmap `record_count` counts parsed hosts (plus dropped
  records), not asset entries; added a two-host explicit-asset fixture test.
- **AS2-5 (Low):** documented the production-mode decryption boundary and
  re-encryption requirement in `docs/OPERATIONS.md` and
  `docs/ARCHITECTURE_V3_ADDENDUM.md`; no migration helper (cap).
- **AS2-3 (Low, deferred):** CONNECT still writes its receipt before the TLS
  handshake; a failed handshake can leave a success-looking receipt. Recorded
  as an open low finding for round 2 (needs a certificate-rejection test).
- **PR2-1 (High):** README capability, proof-boundary, sandbox and "does not
  do" statements updated to match Wave 2 behavior and caps.
- **PR2-2 (Medium):** added the Wave 2 production-mode environment variables,
  CA trust-store flow, crypto compatibility cap and Semgrep provenance note to
  `docs/OPERATIONS.md` and README pointers.
- **PR2-3 (Medium):** relabelled the Semgrep rule pack as an unwired, unexecuted
  draft with no digest in `deploy/docker/tools/README.md`, the rule file header
  and `docs/ROADMAP_V3.md` V3-05; parser provenance now reports
  `ruleset_version: unpinned` for the registry config.
- **PR2-4 (Low):** worker and proxy images now pin `cryptography==51.0.1`
  (superseding the earlier `44.0.0` pin, which failed the Trivy HIGH/CRITICAL
  image scan) and the worker pins `psycopg[binary]==3.3.11`; image
  SBOM/provenance remains unbuilt.
- **PR2-5 (Low):** roadmap and panel trackers now cite `68bf7b7d` and the
  follow-up commit instead of calling Wave 2 uncommitted.
- **PR2-6 (Low):** the `idor_two_account` typo above is corrected.

## Critic loop status (honest)

- Round-1 **Security**, **Correctness & Assurance** and **Product & Provenance**
  critics all ran and returned `CHANGES REQUIRED`. High/Medium findings were
  fixed; AS2-3 (Low) remains open by design note.
- **Update 2027-01-01:** the Wave 2 content was pushed on draft PR #8 as head
  `08aa0aeb` (tree `c864d9a3`), then as final head `22186a82` (tree
  `4ac4c616`, equal to local `3283e267`) with `cryptography==51.0.1` in the
  worker and proxy images after the Trivy image scan failed on `44.0.0`. On
  `22186a82`, CI run `53135901640` (all 11 jobs; corrected from an earlier
  "12 jobs" wording) and Security run `53135901648` passed.
- Fresh round-2 Security, Correctness & Assurance and Product critics ran on
  exact head `22186a82`; all three returned `CHANGES REQUIRED`. Their High and
  Medium findings were fixed in `0276f1c9`; see
  `docs/reviews/v3-wave-2-round-2-fixes.md`. **Update 2027-01-01:** the fixed
  tree was pushed as head `429d044e` (tree `d735512e`, local `e53ea7e2`); CI
  run `53142113525` (all 11 jobs) and Security run `53142113545` passed. Wave 2
  is **not closed**: see the round-4 records.
- Local full Python suite on the pre-fix Wave 2 tree `68bf7b7d`: `Ran 1196
  tests ... OK (skipped=15)`. Focused suites were rerun after the round-1 and
  round-2 fixes.
- Not verified here: native `cryptography` paths (TLS MITM positive path and
  native production crypto are skipped without the package), Docker/Kind/
  Compose builds locally (CI on `22186a82` and `429d044e` passed them), rootless/gVisor/
  AppArmor/SELinux, real Nuclei/sqlmap/Semgrep/nmap binaries, browser driver
  container, console live view.
