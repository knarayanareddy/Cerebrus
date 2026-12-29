# ADR-0003: Signed RoE and one deterministic admission gate

Date: 2026-12-28. Status: accepted for v0.1.

## Context

Brief Phases 02 and the ARTEX intercept pattern require that nothing executes without immutable authorization checked below the agent. An approval screen or model judgement is not a security boundary.

## Decision

- The RoE is a versioned record with scope (include/exclude hosts, CIDRs, repos), testing window, allowed tools, maximum risk tier, budgets, and data policy. It is signed with HMAC-SHA256 (`hmac-sha256:<64 hex>`) over the canonical body hash. Any edit is a new revision that invalidates old approvals.
- `evaluate_action(request)` is pure and fail-closed. Precedence: **any DENY -> DENY; else any approval gap -> REQUIRE_APPROVAL; else ALLOW.** Reason codes are a stable catalog.
- Risk tiers come from the trusted tool manifest (`R0`–`R4`). Agent-supplied risk hints are ignored. `R4` and unknown tiers are denied.
- Every action crosses `ActionBroker.execute`: record the decision event **before** execution; a failed audit write means the tool does not run. Approval consumption happens under the broker lock.
- Approvals are signed with the operator key, bound to the action hash and RoE revision, single-use, and expiring. The broker verifies signatures and computes RoE verification itself from the signing key.
- Fail closed on malformed actions, unknown tools, bad RoE numbers, parse errors, and internal policy errors (`POLICY_ERROR`).

## Consequences

- Scope and risk logic is tested without running tools; the broker is the only tool entry point.
- Approval authenticity depends on the shared operator key (single-operator lab tool). Asymmetric signing is deferred.
- Network-level egress enforcement repeats the scope decision in `http.observe`, not in a separate sidecar.
