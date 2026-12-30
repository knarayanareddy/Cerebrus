# Wave 3 (V2-07..V2-10) — Round 1 fixes record

Date: 2026-12-30. Scope: fixes for round-1 findings in
`v2-wave-3-round-1-{security,assurance,product}.md`. Fixers kept disjoint file
ownership; the orchestrator updated shared models/docs. Verified here with
`/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .` →
`Ran 989 tests`, `OK (skipped=32)`, exit 0 (default `python3` here is 3.9 and cannot
import the package). PostgreSQL/pgvector, Docker, external tool binaries, live
providers, real browser/Chromium and CI remain unverified here.

## High findings

| ID | Fix | Evidence |
|---|---|---|
| SEC3-4 / A-1 (High) | Added `Store.atomic_change` (`BEGIN IMMEDIATE` read-modify-write transaction with busy timeout) in `aegis/store.py`; `Frontier.claim`, `add_intent`, `heartbeat`, `complete`/`fail` and `release` run inside it, so claims are atomic across processes and fence checks happen in the transaction. Added durable `intent_executions` records and a stable `idempotency_key`; the autonomous engine persists/reuses execution results so a crash-after-execution + reclaim does not rerun the handler. | `tests/test_frontier.py::test_multiprocess_claims_are_atomic` (4 processes, 25 intents, each claimed once), `tests/test_autonomous_engine.py::test_crash_after_execution_reclaim_does_not_rerun_handler`. |
| A-2 / SEC3-7 (High) | `aegis/findings.py` adds `proof.harness` to the trusted `PROOF_TOOLS` allowlist without weakening any check (two distinct actions/actors, evidence, `impact_demonstrated`, `cleanup: sandbox_destroyed`, matching rule/asset/finding, independent verifier). Harness output derives `rule_id` from the stored finding in tenant/engagement/asset scope. | `tests/test_proof.py` end-to-end harness upgrade plus single-actor/mismatched-rule negative tests; `tests/test_proof_harness.py`. |
| PROD-1 (High) | Updated `README.md`, `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md` with Wave 3 status, delivered scope, caps, current test count (989, skipped=32), migration `0003_planner.sql`, ADR-0014 and honest unverified labels. | Docs diff; `grep` for stale "not started"/886/no-driver text. |
| PROD-2 (High) | `aegis/tool_manifests.py` now probes the binary version in the same sandboxed constraint (`_probe_version`/`_verify_version`, per-tool `version_flag`) and fails closed with `TOOL_VERSION_MISMATCH` before running; `deploy/docker/tools/*.json` include `version_flag`. | `tests/test_tool_manifests.py` matching/mismatch/missing-binary cases (fake probe). |

## Medium findings

| ID | Fix | Evidence |
|---|---|---|
| SEC3-1 / A-5 / SEC3-7 (Medium/Low) | Harness script disables automatic redirect following (custom opener refuses redirects; impact requires 2xx) and rejects out-of-scope redirect targets; `oob_canary` renamed to `reflected_canary` with in-band wording; docs/roadmap/threat model record the OOB cap. | `tests/test_proof_harness.py` redirect-to-other-loopback-port test, reflected-canary tests. |
| SEC3-2 | `SessionManager.browser` stores a redacted `last_url` (origin + path) plus `last_url_query_sha256` and returns the redacted URL; query values no longer persist in session docs/events. | `tests/test_browser.py` raw-store assertion. |
| SEC3-3 | Browser driver restricts navigation/redirects to allowed origins (`--allow-origin` / `AEGIS_BROWSER_ALLOWED_ORIGINS`, derived from the initial URL and passed by `SessionManager`), aborts cross-origin requests with `BROWSER_REDIRECT_BLOCKED`; session browser fails closed on driver errors. | `tests/test_browser.py` cross-port redirect refusal and error tests; live Chromium unverified. |
| SEC3-6 / A-7 / PROD-5 | `deploy/docker/proxy/proxy_entry.py` requires `AEGIS_PROXY_SCOPE_INCLUDE`, `AEGIS_STORE_PATH`, `AEGIS_EVIDENCE_DIR`, `AEGIS_TENANT_ID`, `AEGIS_ENGAGEMENT_ID`, builds `Store` + `EvidenceStore`, passes them to `RecordingProxy` and fails closed otherwise; in-memory receipt list bounded (`max_in_memory_receipts`, default 1024). | `tests/test_proxy.py` entrypoint config/wiring and bounded-receipts tests. |
| A-8 | Blocked-request receipt/evidence write failures are surfaced: the request stays denied and the response is 502 with the audit error code while the reason code is retained. | `tests/test_proxy.py` failing-store blocked-request test. |
| A-3 | `PgVectorMemoryStore` now mirrors V2-09: `embedding_version`/model/dimensions/validity columns and invalidation fields in `migrations/0003_planner.sql`, fail-closed `EMBEDDING_VERSION_MISMATCH`, tenant-scoped invalidate, explicit reindex and opt-in cross-engagement recall. | SQLite tests pass; PG parity tests in `tests/test_memory.py` skip here (CI-only, unverified). |
| A-4 | Engine/planner facts write both `provenance["worker"]` and `provenance["actor"]`; graph reads either, so worker trace search finds engine facts. | `tests/test_graph_v2.py` actor-provenance test and planner/engine tests. |
| A-6 / PROD-4 / SEC3-8 | Browser Dockerfile enables pinned `playwright==1.49.0` + Chromium install, drops `--no-sandbox`, changes "Hardened" wording to draft/unverified; missing Playwright still exits 3 fail-closed. | `tests/test_browser.py` static assertions; image not built here. |
| A-9 | `run_scan` manifest parameters include `engine` only when non-default (`autonomous`); the denial path and main path share `_run_parameters`, so deterministic runs keep the v1 manifest shape. | `tests/test_autonomous_engine.py` and runner tests in full suite. |
| PROD-3 | Proxy and browser Dockerfiles build from repo root (`COPY aegis/ ...`, `COPY deploy/docker/...`); `deploy/README.md` lists both build commands and the proxy env requirements with unverified labels. | Static COPY-path test in `tests/test_browser.py`/`tests/test_proxy.py`; `deploy/README.md`. |
| PROD-6 | Roadmap/README/ARCHITECTURE_V2 describe the delivered scope (forward proxy that refuses `CONNECT`, session transcript persistence, redacted browser records) and record caps: no MITM/TLS interception, no PTY/tmux containers, no operator browser take-over. | Docs diff. |
| PROD-7 | `docs/THREAT_MODEL.md` adds rows 23–29 for planner/facts trust, embedding/memory, recording proxy, browser driver, proof harnesses, manifest tools and migration/deploy drift, and updates the proof row. | Docs diff. |
| PROD-8 | Roadmap V2-09 acceptance records the cap that the memory-on/off benchmark was not run; memory stays optional with no benefit claim. | `docs/ROADMAP_V2.md`. |
| PROD-9 | `README.md` documents Wave 3 library/worker entry points (autonomous engine/worker payload, proxy, manifest tools, API intake, proof harnesses, memory/sessions) and states the CLI/default scan are unchanged; `PatchSpecialist` wiring text corrected. | `README.md` Optional adapters section. |

## Low findings

| ID | Fix | Evidence |
|---|---|---|
| SEC3-5 / A-10 | `FactStore.record` requires goal and intent to exist in the same tenant/engagement (`GOAL_NOT_FOUND`, `INTENT_NOT_FOUND`, `INTENT_GOAL_MISMATCH`), checks action scope/tool when an `actions` document exists, normalizes `created_at`/`schema_version`, and compensates (removes fact/links) if link writing fails. | `tests/test_planner.py` validation/normalization tests. |
| A-11 | `AnchorStore.add` validates evidence refs exist in the same tenant/engagement when a store is available (`EVIDENCE_NOT_FOUND`, `EVIDENCE_SCOPE_MISMATCH`); tests create real evidence docs. | `tests/test_graph_v2.py`. |
| A-12 | Misplaced `assertRaises` split into explicit legal/illegal transition assertions with error codes. | `tests/test_planner.py`. |
| A-13 / PROD-10 | `aegis/models.py` `COLLECTIONS` replaces unused `frontier` with `intent_executions`; `migrations/0003_planner.sql` aligns `proxy_receipts` hash column names; ADR-0014 describes frontier state in `intents`, `intent_executions`, and the real memory embedding constants. | `aegis/models.py`, `docs/adr/0014-planner-state-models.md`, `migrations/0003_planner.sql`. |
| SEC3-9 | Memory strict search requires an engagement scope: omitted `engagement_id` maps to the empty/default bucket, never the whole tenant, unless `allow_cross_engagement=True` is set explicitly. | `tests/test_memory_v2.py` omitted-engagement test. |
| PROD-11 | `docs/ARCHITECTURE_V1.md` adds a pointer to `docs/ARCHITECTURE_V2.md` and ADR-0014. | Docs diff. |

## Residual notes carried forward

- Docker images (proxy, browser), PostgreSQL/pgvector execution of migration 0003 and
  `PgVectorMemoryStore` parity, real Nuclei/sqlmap/Semgrep/nmap binaries, live
  OpenAI/Ollama embeddings, real Chromium/Playwright runs and CI runs are **not
  verified here**.
- The `intent_executions` idempotency record covers handler side effects in the
  autonomous engine; it does not make an arbitrary external tool/API idempotent if a
  worker dies between the external effect and the record write.
- The canary probe is in-band reflection (`reflected_canary`), not an out-of-band
  callback; MITM/TLS interception, PTY/tmux sessions and operator browser take-over
  remain caps for Wave 4.
