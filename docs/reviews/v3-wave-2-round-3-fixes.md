# V3 Wave 2 — Round 3 Findings Fix Record

Date: 2027-01-01. Scope: fresh round-3 reviews on the fixed local Wave 2 tree at
commit `0276f1c91e84e46fbd90a45e1910558653bfe4a6` (tree
`442866a71bcfb9e671d95a1217f738b635a8f252`, after pushed head `22186a82` and
base `9e82b147`):

- `docs/reviews/v3-wave-2-round-3-security.md` — `NO FURTHER REQUIRED CHANGES`
- `docs/reviews/v3-wave-2-round-3-assurance.md` — `NO FURTHER REQUIRED CHANGES`
- `docs/reviews/v3-wave-2-round-3-product.md` — `CHANGES REQUIRED` (PR2R3-1)

## Fixes applied

- **PR2R3-1 (Medium) stale roadmap "Current state" bullets:** updated the V3-03,
  V3-04, V3-05 and V3-06 "Current state" bullets in `docs/ROADMAP_V3.md` to
  describe the fixed Wave 2 tree and its remaining caps. V3-03 now records
  production crypto/sandbox modes in the worker image (image runtime unverified
  locally) while noting R0/R1 parser isolation is not done. V3-04 records the
  default `CONNECT` TLS MITM path with fail-closed native crypto, browser
  driver requirement, hand-off digests and operator takeover control. V3-05
  records the versioned parsers with normalized findings/facts/coverage while
  keeping the unpinned Semgrep registry config and unwired draft rule pack cap.
  V3-06 records the non-impact probes plus `json_body_canary`, `idor_two_account`
  and `ssrf_callback` on the pinned loopback lab only, with no PTY/tmux daemon
  and no non-loopback/OOB target. Each bullet is marked "after Wave 2 slices;
  still PARTIAL" so it cannot exceed the recorded status.

**Update 2027-01-01:** the round-3 fix tree was pushed as head `429d044e`
(tree `d735512e`, local `e53ea7e2`); CI run `53142113525` and Security run
`53142113545` passed on that head. PR2R3-2 (Low) is now closed by the README,
ROADMAP and EXPERTS updates for head `429d044e`.

## Low notes (optional, not fixed)

- PR2R3-2 (Low): README/trackers now record pushed head `429d044e` (tree
  `d735512e`, local `e53ea7e2`), CI run `53142113525` (all 11 jobs), Security
  run `53142113545` and the full local suite result.
- Security round-3 optional Lows: direct `validate_oracle_evidence` does not
  check `private_url` against `own_object_id` (the full trusted binding does);
  browser audit failure raises after session/evidence persistence; residual
  fixture-server attestation and carried low notes.
- Assurance round-3 optional Lows: harness docstring request-cap mismatch
  (four vs five); `asset` not in `_observable_digest`; CONNECT success receipt
  precedes the TLS handshake.

## Checks

- `python3 -m unittest tests.test_release_artifacts` after the roadmap edit:
  `Ran 39 tests in 12.423s`, `OK`.
- Round-3 critic focused runs on `0276f1c9`: Security 143 tests OK (skipped=2),
  Assurance 184 tests OK (skipped=2), Product 72 tests OK.
- Local full Python suite on `0276f1c9`: `Ran 1203 tests in 190.225s`,
  `OK (skipped=15)`.

## Not verified here

- Native `cryptography` paths (production native signing/AEAD and positive
  CONNECT TLS handshake) remain skipped in this VM.
- Docker/Compose/Kind/Playwright/PostgreSQL/Go/console jobs are not rerun
  locally; they passed in CI run `53142113525` (all 11 jobs) on pushed head
  `429d044e`; Security run `53142113545` passed on that head.
- Real Nuclei/sqlmap/Semgrep/nmap binaries, the Semgrep draft rule pack,
  browser driver container, console live view and live external adapters.
- Round-4 critics ran after this push: Security and Correctness & Assurance
  returned `NO FURTHER REQUIRED CHANGES`, Product returned `CHANGES REQUIRED`
  (PR2R4-1, provenance text updated in the round-4 fix record); wave closure
  has not run.
