# Wave 2 — Round 2 — Fix record

Date: 2026-12-30. Scope: fixes for round-2 findings in
`docs/reviews/v2-wave-2-round-2-{security,assurance,product}.md`.
Fixers: Delivery & Release, Crypto & Isolation, Data & Queue, plus orchestrator
docs/wiring edits.

## High findings

| ID | Fix | Files |
|---|---|---|
| SEC2-1 | `build_release.py --verify` now fails closed on an unsigned manifest (`manifest.signing.signed` false) even when a trusted `--public-key` or `--key` is supplied. Only explicit `--allow-unsigned` returns `ok: true`, and it labels `signed: false`, `trusted_key: false`, and prints a "NOT verified against a trusted key" warning. Tests cover unsigned with no key, with public key, with private key, and with `--allow-unsigned`. | `scripts/build_release.py`, `tests/test_release_artifacts.py`, `docs/RELEASE.md` |

## Medium findings

| ID | Fix | Files |
|---|---|---|
| SEC2-2 | `run_scan` wraps `lease_check` in `_leased()` which sets `lease_lost` and re-raises; it is checked before each objective role, before each broker action (`AgentContext.lease_check` → `agents._perform`), and at the start of `_finalize` before any manifest/report/evidence writes. After lease loss the outer handler writes no state or outputs and returns `status=failed, exit=1, error=STALE_FENCE_TOKEN`. | `aegis/runner.py`, `aegis/agents.py` |
| SEC2-3 | `EvidenceStore.rekey(..., store=...)` updates persisted `evidence` records after rewriting files/meta and refuses a record with mismatched tenant, engagement or hashes (`REKEY_STORE_RECORD_MISMATCH`). CLI `evidence rekey` accepts `--store` (SQLite) and `--store-dsn` (PostgreSQL) and reports `store_updated`; without a store, stale legacy records still fail closed with `ENCRYPTION_LABEL_MISMATCH`. Tests cover legacy AEGIS1 artifact + persisted record, rekey, new-key read, old-key failure, meta tamper and mismatch. | `aegis/evidence.py`, `aegis/cli.py`, `tests/test_evidence_encryption.py`, `tests/test_cli_v2.py`, `README.md`, `docs/THREAT_MODEL.md` |
| A2-01 | Removed stale limitation strings from runtime manifests/reports and current docs: `aegis/runner.py` limitations, `aegis/report.py` default limitations, `docs/PRODUCT_CHARTER.md` (scope, sandbox gates, known limits), `docs/UPSTREAM_MAPPING.md` (capability rows and deferred list), and `tests/test_e2e.py` expected phrase. Wording now says scope is host/CIDR/repo by default with optional signed-RoE port/protocol/method entries; seccomp/rootless are library-only opt-in and no shipped caller enables them; fence tokens and idempotent side effects exist with live-PG/CI caveats. | `aegis/runner.py`, `aegis/report.py`, `docs/PRODUCT_CHARTER.md`, `docs/UPSTREAM_MAPPING.md`, `tests/test_e2e.py` |
| A2-02 | `JobRunner._handle_run` classifies a `run_scan` result with `error == "STALE_FENCE_TOKEN"` as `WorkerError("STALE_FENCE_TOKEN")`, not generic `RUN_FAILED`. Added `RealRunnerLeaseLossTests` with five tests using real `run_scan`: loss before first action (0 actions, no manifest/report), mid-run loss (only `source.list` runs), loss before `_finalize` (no manifest/findings/SARIF/report/evidence-bundle files), worker with real `run_scan` (outcome FAILED/STALE_FENCE_TOKEN, one action, no job events), and worker classification of stale failed result (no finish/events). | `aegis/worker.py`, `tests/test_job_fence.py` |
| PR2-01 | README release/E2E commands fixed: real tarball name `cerebrus-aegis-v1.0.0.tar.gz`, usable `--public-key release.pub.json` example, console build step before E2E, standalone E2E install/test commands. | `README.md` |
| PR2-02 | README and `docs/THREAT_MODEL.md` now call seccomp-bpf and rootless podman/gVisor **library-only opt-in** and state that no shipped CLI/worker/tool caller enables them yet. | `README.md`, `docs/THREAT_MODEL.md`, `docs/PRODUCT_CHARTER.md`, `docs/UPSTREAM_MAPPING.md` |
| PR2-07 | Wave trackers updated with the V2-06 cap: locally verified vs CI-only/unverified vs real-host drills, and V2-06 is not marked fully done. | `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md` |

## Low findings

| ID | Fix | Files |
|---|---|---|
| SEC2 low 1 | `EventBus.pump` lets every durable consumer process an item before failing it, so one consumer's exception does not starve the others; test added. Head-of-line blocking from a poisoned receipt remains an explicit residual documented in the pump docstring. | `aegis/outbox.py`, `tests/test_job_fence.py` |
| SEC2 low 2 | Malformed bundled `release-key.json` is wrapped into a clean JSON `ok: false` exit 1 result (no traceback); test added. | `scripts/build_release.py`, `tests/test_release_artifacts.py` |
| A2-03 | `tests/test_worker.py` plaintext-evidence check uses `is_encrypted()` so an `AEGIS2` leak would fail. | `tests/test_worker.py` |
| A2-04 | `tests/test_job_fence.py` docstring updated to describe both in-memory/fake tests and `PgFenceTests` (skipped locally without PostgreSQL). | `tests/test_job_fence.py` |
| A2-05 | No shipped service calls `subscribe_durable` yet (`EventBus` supports it and tests exercise it). Recorded as a residual low note; the durable consumer path is available for the relay/API integration in a later wave. | `docs/ROADMAP_V2.md` |
| PR2-03 | `docs/RELEASE.md` backup list corrected to `api_tokens` and includes `job_side_effects` and `outbox_deliveries`. | `docs/RELEASE.md` |
| PR2-04 | `deploy/README.md` stale numeric test count removed. | `deploy/README.md` |
| PR2-05 | `docs/RELEASE.md` documents the exact live-adapter secret → environment mapping, including `AEGIS_LIVE_GITHUB_TOKEN`. | `docs/RELEASE.md` |
| PR2-06 | Version grammar aligned to `^v\d+\.\d+\.\d+(?:-rc\.\d+)?$` in `build_release.py`, `render_release_notes.py`, `release.yml` and docs; tests cover accepted and rejected forms. | `scripts/build_release.py`, `scripts/render_release_notes.py`, `.github/workflows/release.yml`, `docs/RELEASE.md`, `tests/test_release_artifacts.py` |

## Checks run

- `python3 -m unittest discover -s tests -t .` → see round-2 re-review results (full count in README).
- Targeted: `tests.test_release_artifacts tests.test_deploy_manifests` → 61 tests OK (1 skipped); `tests.test_evidence tests.test_evidence_encryption tests.test_cli_v2 tests.test_cli_remediation` → 73 OK; `tests.test_worker tests.test_runner_v2` → 31 OK; `tests.test_job_fence tests.test_worker tests.test_outbox tests.test_forge tests.test_pgstore tests.test_e2e tests.test_e2e_remediation` → 91 tests OK (8 skipped). Go tests unchanged and pass.

## Not verified here

- Live PostgreSQL execution of `migrations/0002_job_fence.sql`, fencing SQL, `--store-dsn` rekey persistence (CI postgres job runs `tests.test_job_fence`; local system Python skips PostgreSQL tests).
- Native `cryptography` parity (CI installs pinned wheel); rootless podman/gVisor; adversarial seccomp blocked-syscall profiling.
- Docker/Compose smoke, kind/Kubernetes, Playwright browser E2E, GitHub Actions runs, live adapters (OpenAI/Anthropic/GitHub/Neo4j), release signing secret in Actions.
- Console typecheck/test/build (no `console/node_modules` here).
