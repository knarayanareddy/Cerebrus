# Compatibility fixtures (V2-14)

Date: 2026-12-30. These small fixtures are frozen old-release inputs. Every
release must keep `tests/test_compat_upgrade.py` passing against them so old
signed evidence and stored state still read and verify after an upgrade.

## Files

- `v1_signed_bundle/` — a v1.0-format evidence bundle (`schema_version: 1.0`)
  signed with the legacy tagged HMAC signature format (`hmac-sha256:<hex>`).
  The signing key is a **synthetic test-only key** (`0x01` repeated 32 times),
  not a secret. `tests/test_compat_upgrade.py` verifies the bundle with that
  key and checks tamper detection.
- `v1_state/finding.json` and `v1_state/run.json` — v1.0-era stored document
  shapes without Wave 3 planner fields. Tests load them with current models and
  store code.
- `wave3_proof_harness.json` — a frozen pre-Wave-4/Wave-3 `proof.harness` payload
  without the Wave 4 `contract_version`/plugin/control fields. Wave 4 deliberately
  tightened verification to fail closed: this payload must return
  `PROOF_CONTRACT_VERSION_INVALID` (no silent legacy re-verification).

## Rules

- Do not edit an old fixture to make a new release pass.
- When a release changes a format, add a new fixture and keep verifying the
  previous one.
- Generated fixtures contain no real target data, keys or secrets.
