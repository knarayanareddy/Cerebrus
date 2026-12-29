# ADR-0001: Python modular monolith for the v0.1 control plane

Date: 2026-12-28. Status: accepted for v0.1.

## Context

The AEGIS brief proposes a Go control plane (`cmd/api`, `internal/...`), Python agent workers, React console, and PostgreSQL. The v0.1 execution environment has Python 3.12 and no Go toolchain. We need a runnable, testable vertical slice that keeps the brief's module boundaries.

## Decision

Implement the v0.1 control plane, policy gate, evidence store, tools, agents, and CLI as one Python package (`aegis/`) using only the standard library. Keep the boundaries from the brief: policy, scope/egress, evidence, findings, supervisor, tools, broker, agents, runner, report. No module may skip the broker to execute a tool.

## Consequences

- Fast to run and test from a clean checkout: `python3 -m unittest discover -s tests -t .`.
- No Go/OpenAPI/protobuf artifacts yet. A future Go port can reuse `docs/ARCHITECTURE_MVP.md` and `schemas/`.
- Python gives weaker process isolation than a compiled control plane; v0.1 is in-process and documented as not a sandbox.
- Revisit when a durable multi-user service or stronger isolation is required (Phase 03/09).
