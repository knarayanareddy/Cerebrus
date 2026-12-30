# Cerebrus — AEGIS v2 Wave 3 — Critic loop summary

Date: 2026-12-30. Scope: Wave 3 items V2-07, V2-08, V2-09, V2-10 on branch
`freebuff/186f5358ba4d2835c4843a04`. Contract: `docs/ARCHITECTURE_V2.md`;
model-change ADR: `docs/adr/0014-planner-state-models.md` (accepted, additive
`aegis/models.py` changes); migration: `migrations/0003_planner.sql`.

## Loop record

| Round | Security | Assurance | Product | Records |
|---|---|---|---|---|
| 1 | CHANGES REQUIRED (1 High, 3 Medium, 5 Low) | CHANGES REQUIRED (2 High, 7 Medium, 4 Low) | CHANGES REQUIRED (2 High, 7 Medium, 2 Low) | `v2-wave-3-round-1-{security,assurance,product}.md`, fixes in `v2-wave-3-round-1-fixes.md` |
| 2 | NO FURTHER REQUIRED CHANGES (4 optional Low notes) | NO FURTHER REQUIRED CHANGES (4 optional Low notes) | CHANGES REQUIRED (3 Medium doc-consistency findings) | `v2-wave-3-round-2-{security,assurance,product}.md`, fixes in `v2-wave-3-round-2-fixes.md` |
| 3 | NO FURTHER REQUIRED CHANGES | NO FURTHER REQUIRED CHANGES | NO FURTHER REQUIRED CHANGES | `v2-wave-3-round-3-{security,assurance,product}.md` |

**Status: closed at round 3.** All three fresh critics returned
`NO FURTHER REQUIRED CHANGES`; remaining notes are optional Low or recorded caps.

## What was delivered

- **V2-07:** durable `goals`, immutable `facts` with evidence lineage,
  `evidence_links`, and a store-backed `Frontier` (`aegis/planner.py`,
  `aegis/frontier.py`). Claims/complete/fail/release/heartbeat and dependency-safe
  `add_intent` run inside `Store.atomic_change` (`BEGIN IMMEDIATE`), with monotonic
  fence tokens, leases and durable `intent_executions` results. Fact recording
  requires existing in-scope goal/intent, validates action scope when present,
  normalizes time/version, and compensates failed link writes. SQLite document
  collections plus additive `migrations/0003_planner.sql`.
- **V2-08:** optional `run_scan(..., engine="autonomous")` and `AutonomousEngine`
  with deterministic default; the default manifest keeps the v1 shape (`engine`
  only when non-default, both normal and denial paths). Engine facts record
  `worker` + `actor` provenance and wake the planner. Advisory `MentorReflector`
  hook and constraint-gated `PatchSpecialist` wiring in `RemediationWorker`.
- **V2-09:** versioned embeddings (`embedding_version`, model, dimensions) with
  hashed fallback and optional OpenAI/Ollama providers via injected HTTP openers;
  mixed versions fail closed (`EMBEDDING_VERSION_MISMATCH`); explicit reindex,
  tenant-scoped invalidation, strict engagement scoping unless cross-engagement
  recall is opted in; advisory `ChainAST` summarization; graph anchors with
  evidence-scope validation and worker trace search.
- **V2-10:** loopback-only recording forward proxy (`aegis/proxy.py`; refuses
  `CONNECT`, checks egress on every request and redirect, pins resolved IPs, bounds
  bodies, redacts receipts, bounded in-memory receipts, surfaces blocked-request
  audit failures, container entrypoint requires durable scope/store/evidence env);
  draft browser driver container manifest (pinned Playwright/Chromium, no
  `--no-sandbox`, origin-checked navigation, redacted session URL + query hash);
  pinned manifest tools with strict argv and runtime version probing; JSON
  OpenAPI/Swagger/Postman intake; reversible proof harnesses (auth-diff/IDOR,
  canary SQL/XSS, in-band `reflected_canary`) wired through the trusted two-actor
  `FindingService.record_proof()` allowlist without weakening checks.

## Verification in this environment

- `python3 -m unittest discover -s tests -t .` with the available Python 3.13
  interpreter → `Ran 989 tests`, `OK (skipped=32)`, exit 0 (default `python3` here
  is 3.9 and cannot import the package). Skips are PostgreSQL/`psycopg`,
  optional native `cryptography`, console-build and environment checks.
- Round-2 and round-3 critics ran 121 targeted Wave 3 tests (`OK`, 1 skipped) and
  Product ran 58 deploy/manifest/proxy/browser tests (`OK`, 1 skipped).
- `tests/test_deploy_manifests.py` passes after preventing `__pycache__` writes
  into `deploy/` when tests load the deploy scripts.

## Caps and residual risks (recorded, not hidden)

- **Docker / Compose / Kubernetes:** the proxy and browser images were **not built
  or run here**. `deploy/README.md` documents repo-root build commands and env
  requirements; CI or a real host must build and smoke-test them. No Compose/kind
  wiring for the draft images is included yet.
- **PostgreSQL 16 + pgvector:** no server/`psycopg` here. `migrations/0003_planner.sql`,
  PostgreSQL planner tables and `PgVectorMemoryStore` version/invalidation/reindex
  parity are verified by inspection and skip locally; the CI PostgreSQL job must run
  them. `intent_executions` has no dedicated typed table yet (uses generic `PgStore`
  documents).
- **Real browser/Chromium, external tool binaries, live OpenAI/Ollama embeddings,
  Neo4j/GitHub, CI workflows:** not run here; tested with loopback fakes, mocks or
  static checks only.
- **V2-10 scope caps:** the recording proxy is a forward proxy that refuses
  `CONNECT`, not a MITM/TLS interception proxy; there are no persistent PTY/tmux
  containers and no operator browser take-over; the canary probe is in-band
  reflection (`reflected_canary`), not an out-of-band callback.
- **V2-09 benchmark cap:** the memory-on/off benchmark was not run; memory stays an
  optional adapter with no benefit claim.
- **Residual low notes:** a hard crash after an external side effect but before
  `record_execution` can re-run the handler on reclaim (full closure needs
  tool/broker-level idempotency keys for arbitrary external tools);
  `intent_executions` stores handler results without redaction/size cap;
  external operator-supplied browser drivers are trusted to enforce their own
  origin checks; tool version probing uses substring match.

## Honest boundary

Cerebrus is not production ready and is not claimed to be better than Decepticon,
PentAGI, ARTEX or Strix. Wave 4 (V2-11..V2-15) is not started. C2, persistence,
lateral movement, credential dumping, destructive actions and real-data exfiltration
stay rejected by `docs/PRODUCT_CHARTER.md`.
