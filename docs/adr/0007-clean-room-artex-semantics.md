# ADR-0007: Clean-room reuse of ARTEX semantics under Apache-2.0

Date: 2026-12-28. Status: accepted for v0.1. Legal review still required before public release or any code import.

## Context

ARTEX is AGPL-3.0 and contributes the strongest assurance ideas (admission gate, scoped egress, evidence-bound findings, coverage ledger, retest states). Decepticon and Strix are Apache-2.0; PentAGI is MIT plus a separate EULA. The project intends to ship under Apache-2.0.

## Decision

Implement ARTEX-inspired behaviour from the brief's descriptions and our own contract and tests. Do not copy AGPL code, prompts, schemas, or test fixtures. Record every module's inspiration in `docs/PROVENANCE.md`, pin upstream sources in `docs/pinned-sources.lock` (currently UNPINNED), and make an explicit licence decision (`docs/LICENSE_DECISION.md`). Use the project licence Apache-2.0.

## Consequences

- The repository stays free of AGPL obligations. If a future feature depends on AGPL-only implementation detail, the project must either re-implement it clean-room with documented behaviour or adopt AGPL deliberately through a new ADR.
- Upstream commit pins must be resolved before any code import. Today no import has happened.
- Independent legal review is an open item in the Phase 00 deliverables.
