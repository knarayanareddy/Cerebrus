# Cerebrus — AEGIS V4 Architecture Addendum

Date: 2027-01-01. This addendum records the deliberate contract change for
V4-02 (verification semantics). It extends `docs/ARCHITECTURE_V1.md`,
`docs/ARCHITECTURE_MVP.md` and their addenda. Trusted proof checks,
`record_proof` two-actor/two-action rules and `AGENTS.md` rule 4 are unchanged.

## 1. Static corroboration is not dynamic proof

A second static `code.scan` match of the same rule, file, sink fingerprint and
occurrence is **corroboration**, not reproduction. `VerifierAgent` now records it
through `FindingService.record_static_corroboration`:

- Finding status stays `TRIAGE` (or `RETEST_REQUIRED` while a rediscovered
  finding is rechecked); it never becomes `VALIDATED`.
- Proof level is capped at `CORROBORATED`; `VALIDATED` still requires proof at
  least `REPRODUCED` and fresh independent evidence from a different action and
  actor.
- The history entry records `basis: RULE_RECONFIRMED` and event
  `proof_upgraded`; the independent run id, actor, new evidence ref and
  verification action id are checked with the same fail-closed rules as
  validation.
- A static `code.scan` re-match, including a regex hit plus a matching
  source-to-sink taint hit from the same action/evidence artifact, is still
  static analysis and stays `CORROBORATED`; it is never promoted to
  `VALIDATED`/`REPRODUCED`. Only fresh evidence from a genuinely different
  independent action (for example dynamic `http.observe` for HTTP findings, or
  an explicit approved proof action) may validate a finding. HTTP header and
  cookie findings keep their fresh dynamic `http.observe` validation.
- Rules without a different independent action (for example hardcoded-secret,
  debug configuration, regex/taint code findings and taint-only SSRF) remain
  `TRIAGE`/`CORROBORATED` until a different dynamic or approved proof action
  verifies them.

## 2. Runner, report and benchmark behavior

- `run_scan` counts only confirmed findings in `confirmed_findings` and the
  manifest/report counts, but treats corroborated `TRIAGE`/`RETEST_REQUIRED`
  findings as reportable for the `fail_on`/exit gate. A high corroborated static
  finding still fails the gate instead of looking clean.
- `build_sarif` includes confirmed findings with `verified: true` and
  corroborated findings with `verified: false`, `corroborated: true`; Markdown
  and JSON keep the confirmed/unconfirmed split honest.
- The deterministic local benchmark still observes all rules in
  `findings.json`; `confirmed_findings` counts only `VALIDATED` results. The
  local lab thresholds are now 5 validated findings for full web scans
  (`lab_full_blind`/`lab_full_hinted`, the fresh dynamic HTTP header/cookie
  findings) and 0 for `lab_source_only_blind`, because static-only code findings
  are honestly `CORROBORATED`; the proof gate still requires `REPRODUCED` for
  every confirmed finding.
- Remediation/retest still require `VALIDATED`; they reject `TRIAGE` findings
  with `FINDING_NOT_VALIDATED`/`FINDING_NOT_RETEST_REQUIRED`. Retest static
  probes never confirm `STILL_REPRODUCIBLE` (static-only probe stays
  non-confirmed/fail-closed); a clean retest with a changed source tree can
  still reach `FIXED` only through the existing transitions and environment
  checks.

No caller-supplied trust flag, proof claim, environment-match boolean or
verification status is accepted by these paths. Unknown or stale claims still
fail closed.
