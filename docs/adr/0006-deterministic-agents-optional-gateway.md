# ADR-0006: Deterministic reference agents; optional model gateway

Date: 2026-12-28. Status: accepted for v0.1.

## Context

The brief combines LLM agent orchestration (Decepticon, PentAGI, Strix) with strict policy and evidence requirements. Real LLM runs need provider credentials, prompt-injection defenses, and cost controls that v0.1 cannot validate. The user still needs a useful, honest run against a local lab.

## Decision

- Ship four deterministic, fresh-context specialists: Recon, Code Auditor, Web Tester, Verifier. They propose typed actions through the broker and never call a model.
- Static analysis is a fixed, versioned rule set inside the `code.scan` tool (nine minimum rules) with positive and negative fixtures. It does not execute target code.
- Keep `aegis/gateway.py` as an optional tiered adapter (HIGH/MID/LOW, ordered providers, circuit breaker, usage accounting). No real provider is configured. Built-in agents never call it.
- A supervisor fingerprints normalized actions, caps identical and total actions, tracks progress by unseen evidence digest, and enforces token/cost/wall limits. Its state is persisted for resume, and interventions are logged.

## Consequences

- Runs are reproducible and cheap; no secrets leave the host.
- Detection breadth is limited to the rules; no business-logic or auth testing.
- Adding an LLM specialist later requires an untrusted-output boundary for model input, tool allowlists, and a new threat model before it can touch the broker.
