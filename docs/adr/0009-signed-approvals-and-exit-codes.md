# ADR-0009: Signed approvals, persisted limits, and honest exit codes

Date: 2026-12-28. Status: accepted (round-0 review resolution).

## Context

The round-0 expert panel found that the first draft of the contract let database rows act as approvals, reset budget and supervisor limits on resume, and exit `0` for incomplete runs. Those are bypasses of the brief's guarantees (G2, G9).

## Decision

1. **Signed approvals.** `Approval` carries `key_id` and `signature` (`hmac-sha256:<hex>`) over a canonical body of approval ID, engagement, action hash, RoE revision, approver, strength, timestamps, and key ID. The broker verifies every stored approval before passing it to policy, passes only verified approvals to `evaluate_action`, reports invalid matching approvals through `invalid_approval_count`, and consumes a used approval atomically under its lock. The `approve` CLI command signs one exact action hash.
2. **Audit before execution, fail closed.** Decision events are written before tool execution. A failed write returns `AUDIT_WRITE_FAILED` and the tool does not run. Evidence or event-write failure after execution reports `error`, never `executed`.
3. **Persisted budgets and supervisor state.** The broker loads and saves `BudgetState` via the store on every attempt. The supervisor serializes its counters (`to_dict` / `from_dict` / persistence hook) under the run record, so a resumed run cannot reset limits.
4. **Honest exit codes.** Add `EXIT_INCOMPLETE = 6` and `EXIT_PAUSED = 7`; precedence `1 > 3 > 4 > 7 > 6 > 2 > 0`; the run manifest records `expected_coverage`, `coverage_unaccounted`, and `incomplete_reasons`.
5. **Durable environment for FIXED.** Run records store an environment record and digest (`asset`, `target_url`, `source_digest`, `tool_versions`). The finding service compares digests when transitioning to `FIXED`; a caller boolean is not accepted.

## Consequences

- Approvals can no longer be forged by inserting a row without the operator key. The shared HMAC key remains a documented limitation.
- Crash/resume keeps the same hard limits and does not create duplicate findings.
- CI sees a non-zero exit for blocked, unaccounted, paused, cancelled, denied, or failed runs.
