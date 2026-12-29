# ADR-0005: Evidence-bounded findings and independent verification

Date: 2026-12-28. Status: accepted for v0.1.

## Context

ARTEX and Strix both treat proof as separate from detection. The brief forbids equating model confidence or a severity label with verification.

## Decision

- Evidence is content-addressed: raw bytes under `raw/<sha256>`, redacted copy under `redacted/<sha256>`, metadata under `meta/<evidence_id>.json`. Verification checks both files against the artifact record and the metadata copy.
- Every finding starts `DRAFT` at proof level `OBSERVED`, with at least one evidence reference owned by the same tenant and engagement. Identity is a trusted dedup key over tenant, engagement, asset, class, rule, target, sink fingerprint and occurrence. Caller-provided dedup keys are rejected.
- Proof levels are ordered: `OBSERVED < CORROBORATED < REPRODUCED < IMPACT_DEMONSTRATED`. Levels can only rise.
- `VALIDATED` requires: an actor different from the creator, proof `>= REPRODUCED`, new hash-valid verification evidence not in the discovery set, and a verification action ID different from every discovery action ID. `validated_run_id` and `validated_by` are recorded.
- `FIXED` requires a completed retest run record in the same engagement and tenant, different from the discovery run, with a matching environment digest and fresh valid evidence at `>= REPRODUCED`.
- Severity overrides are allowed only for human actors (`user:*`, `operator:*`) with a written reason.
- Bundles export artifacts plus a manifest (optionally HMAC-signed) and include `roe_hash` and `run_id`. Verification is honest: it proves consistency with the manifest, not tamper-proof storage.

## Consequences

- Static rules can reach `REPRODUCED` only by independent deterministic re-derivation from raw source with the exact same location, or by re-observation for HTTP conditions. v0.1 does not produce `IMPACT_DEMONSTRATED`.
- Raw evidence keeps original bytes (may contain secrets); reports and the viewer use redacted data only.
- Remediation and automated retest loops are deferred. The FIXED preconditions are enforced at service level for future callers.
