# Wave 3 (V2-07..V2-10) — Round 3 Correctness & Assurance Review

Date: 2026-12-30
Reviewer: fresh Correctness & Assurance Critic (did not implement or fix Wave 3)
Scope: uncommitted Wave 3 working tree on branch `freebuff/186f5358ba4d2835c4843a04`,
after round-2 doc/`AGENTS.md` fixes. Code and tests are unchanged since the round-2
review; the round-2 edits were documentation-only.

## Commands run

- Read `docs/reviews/v2-wave-3-round-2-assurance.md`,
  `docs/reviews/v2-wave-3-round-1-assurance.md`,
  `docs/reviews/v2-wave-3-round-2-fixes.md`, `docs/ARCHITECTURE_V2.md`,
  `docs/adr/0014-planner-state-models.md`, `AGENTS.md`, and `docs/EXPERTS_V2.md`.
- `git status --short` to confirm the changed/new file set (code, migration, deploy,
  tests and docs; no unexpected artifacts).
- Targeted: `/opt/homebrew/bin/python3.13 -m unittest tests.test_planner
  tests.test_frontier tests.test_autonomous_engine tests.test_memory_v2
  tests.test_graph_v2 tests.test_proxy tests.test_browser tests.test_tool_manifests
  tests.test_proof_harness tests.test_proof`
  → `Ran 121 tests in 13.579s`, `OK (skipped=1)`, exit 0.
- Default `python3` here is 3.9 and cannot import the package, so Homebrew Python
  3.13 was used. The orchestrator's full-suite observation is `Ran 989 tests`,
  `OK (skipped=32)`, exit 0; not re-run by this critic.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Goal/intent/fact state machines and lineage | 8/10 | Legal transitions, evidence-required completion, immutable facts, goal/intent/action scope checks and compensating link writes remain covered by passing tests. |
| Frontier leases, fencing, restart safety | 8/10 | `Store.atomic_change` (`BEGIN IMMEDIATE`) keeps claim/add/complete/fail/release atomic across processes; 4-process claim test and crash/reclaim idempotency test pass; residual crash window before execution-record write remains a recorded Low. |
| Autonomous engine determinism and default path | 8/10 | Two inputs produce different graphs; facts wake the planner; deterministic manifests keep the v1 parameters shape (`engine` only when non-default) in both normal and denial paths. |
| Embedding-version memory and invalidation | 7/10 | SQLite parity, strict engagement scoping, invalidation and reindex tests pass; `PgVectorMemoryStore` parity and migration 0003 columns remain CI-only/unverified here. |
| Graph anchors and worker trace search | 8/10 | Anchor evidence scope validation and worker/actor provenance trace search are covered; graph output stays deterministic, redacted and tenant-scoped. |
| Recording proxy receipts and limits | 8/10 | Loopback bind, pinned IP, blocks, redaction, bounded in-memory receipts, persisted container entrypoint and surfaced blocked-request audit failures pass tests. |
| Tool manifests and API intake | 8/10 | Strict argv, opt-in registration, loopback network, missing-binary and version-mismatch fail-closed paths pass with mocks; real binaries unverified. |
| Reversible proof harnesses | 8/10 | Redirect refusal, in-band `reflected_canary` wording, and `proof.harness` through trusted two-action/two-actor `record_proof()` checks pass positive and negative tests. |
| Browser container and sessions | 7/10 | Session URL redaction, origin-checked driver, pinned Playwright install and no `--no-sandbox` are covered statically/fake-runner; real Chromium and image build unverified. |
| Test quality and fake-vs-live honesty | 8/10 | Round-2 doc updates keep fake-vs-live labels honest (draft/unverified container wording, `proof.harness` trusted rule in `AGENTS.md`); unverified surfaces stay labeled. |

## 2. Round-1/2 finding disposition

Round-1 High and Medium findings (A-1..A-9) and Lows (A-10..A-13) were verified fixed
in round 2 and remain fixed here; the 121 targeted tests pass. Round-2 assurance
verdict was `NO FURTHER REQUIRED CHANGES`. Round-2 fixes were documentation-only and
do not touch code, tests, migration or deploy files. Spot checks:

- `AGENTS.md` rule 4 now matches `aegis/findings.py` `PROOF_TOOLS = {"proof.lab_demo",
  "proof.harness"}` and lists the unchanged trusted checks.
- `docs/ARCHITECTURE_V2.md` and `docs/adr/0014-planner-state-models.md` describe the
  delivered forward proxy, draft browser manifest, `intent_executions` and typed PG
  tables accurately, with the V2-09 benchmark cap recorded.
- No new code or test change was introduced after the round-2 review.

## 3. Findings

No Blocker, High or Medium findings.

## 4. Low notes (optional; not blocking — carried forward)

- **L-1 — Crash window before `record_execution`.** A hard crash after an external
  side effect but before the durable `intent_executions` write still re-runs the
  handler on reclaim. Closing it fully needs broker/tool-level idempotency keys.
- **L-2 — `intent_executions` has no dedicated PostgreSQL table yet** in
  `migrations/0003_planner.sql`; it uses the generic `PgStore` document collection
  and ADR-0014 now records this.
- **L-3 — External operator-supplied `BROWSER_DRIVER` implementations** are trusted
  to enforce their own origin checks; the shipped draft driver blocks cross-origin
  navigations.
- **L-4 — PostgreSQL parity and container/browser/tool binaries remain unverified
  here.** `PgVectorMemoryStore` parity, `migrations/0003_planner.sql`, Docker builds,
  real Chromium/Playwright, real Nuclei/sqlmap/Semgrep/nmap, live providers/Neo4j/
  GitHub and CI runs were not executed in this VM.

## 5. What was NOT verified

- **PostgreSQL 16 + pgvector.** No server/`psycopg`; `migrations/0003_planner.sql`,
  `PgVectorMemoryStore` SQL and PG parity tests in `tests/test_memory.py` were not
  executed (skipped; CI-only).
- **Docker / Compose / Kubernetes and container builds.** No Docker daemon; proxy and
  browser Dockerfiles were checked statically and by COPY-path tests only.
- **Real Chromium/Playwright.** Browser tests use a fake runner and driver helpers;
  live navigation/redirect handling and live view are unverified.
- **External tool binaries (Nuclei, sqlmap, Semgrep, nmap).** Not installed; argv,
  version probe and sandbox paths tested with mocks/fakes only.
- **Live OpenAI/Ollama embeddings, Neo4j, GitHub and CI workflows.** Not run; only
  loopback fakes and injected openers.
- **Full suite in this critic run.** Only the 121 targeted Wave 3 tests were run; the
  full suite (`989 tests`, `OK (skipped=32)`) was reported by the orchestrator.

## 6. Verdict

**NO FURTHER REQUIRED CHANGES**

Round-1 High and Medium findings remain fixed with passing tests, round-2 fixes are
documentation-only and consistent, and no new assurance defect was found. Remaining
Low notes and unverified surfaces are explicitly recorded and do not block Wave 3
closure.
