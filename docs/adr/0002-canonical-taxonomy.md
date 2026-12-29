# ADR-0002: One canonical workflow taxonomy

Date: 2026-12-28. Status: accepted for v0.1.

## Context

The four upstream projects use different workflow vocabularies (OPPLAN objectives, PentAGI flows/tasks/subtasks, ARTEX intents, Strix agents). The brief requires one hierarchy to avoid state drift.

## Decision

Use **Engagement → Objective → Intent → Action** as the only execution hierarchy. Model `Observation`, `Asset`, `EvidenceArtifact`, `Finding`, `Approval`, and `RunEvent` separately in `aegis/models.py`. Every ID is immutable and prefixed (`eng_`, `obj_`, `int_`, `act_`, `obs_`, `ev_`, `fnd_`, `apr_`, `evt_`). Objective lifecycle is validated in the domain layer: `PENDING → IN_PROGRESS | SKIPPED | CANCELLED`, `IN_PROGRESS → DONE | BLOCKED | CANCELLED`, `BLOCKED → IN_PROGRESS` (resume only); terminal states are `DONE`, `SKIPPED`, `CANCELLED`.

## Consequences

- One event log and one set of state rules; reports and resume read the same records.
- OPPLAN is not a second database. A future plan projection is derived from Objective rows.
- Asset/exploration graph tables from the brief are deferred; assets are stored as documents in v0.1.
