# Wave 2 — Round 1 — Fix record

Date: 2026-12-30. Scope: fixes for round-1 findings in
`docs/reviews/v2-wave-2-round-1-{security,assurance,product}.md`.
Fixers: Data & Queue, Crypto & Isolation, Delivery & Release, plus orchestrator
docs/tracker/wiring edits. Verification: full Python suite, Go tests/vet, targeted
release/deploy tests (see "Checks" below).

## High findings

| ID | Fix | Files |
|---|---|---|
| SEC-1 | Release workflow passes `github.ref_name`, `github.ref_type` and `inputs.version` only through step `env:`; no `${{ }}` expressions in any `run:` block; version is validated before `GITHUB_ENV`. Static test fails on untrusted interpolation in `run:` blocks and tests rejection of `v1.0.0$(id)` / `$(touch /tmp/injected)`. | `.github/workflows/release.yml`, `tests/test_release_artifacts.py` |
| A-01 | Added live PostgreSQL tests in `tests/test_job_fence.py` (skipped cleanly when `pg_support.pg_dsn()` is `None`) covering token bumps, stale finish/renew rejection, fenced writes for put/event/decision/approval/side-effect/receipt, side-effect replay/key reuse, outbox duplicate delivery, stale STARTED reclaim, exhausted FAILED retry, and 0001→0002 upgrade + idempotent re-apply. CI `postgres` job now runs `tests.test_job_fence`. Removed `inspect.getsource` assertions (A-08). | `tests/test_job_fence.py`, `.github/workflows/ci.yml`, `migrations/0002_job_fence.sql`, `aegis/pgstore.py` |
| P-01 | README and `docs/THREAT_MODEL.md` updated for Wave 2: port/method scope exists only when present in the signed RoE; fence tokens and idempotent side effects described with live-PG caveat; opt-in seccomp/rootless runner; `AEGIS2` default and legacy `AEGIS1` verification; CLI rotation; migration 0002; test count 870 (12 skipped); unverified items labeled. | `README.md`, `docs/THREAT_MODEL.md` |
| P-02 | `compose-smoke` CI job now sets up Node, runs `npm ci` and builds the console before `scripts/compose_smoke.py`, so `console/dist` exists for the control-plane image. | `.github/workflows/ci.yml` |

## Medium findings

| ID | Fix | Files |
|---|---|---|
| SEC-2 / P-05 | `build_release.py --verify` requires a trusted key (`--public-key` file/hex, or `--key` for CI); bundled `release-key.json` fails closed unless `--allow-bundled-key` is passed, and the output is labeled `trusted_key: false` (self-consistent, not authenticated). Docs state the out-of-band trust model and give an external-verifier example. Test swaps in an attacker-signed replacement set and requires failure without the trusted key. | `scripts/build_release.py`, `docs/RELEASE.md`, `tests/test_release_artifacts.py` |
| SEC-3 / A-03 | `_http_observe` passes the effective method to `egress.check_url` and `check_redirect`; active probe/browser/proof handlers and runner preflight pass their methods. Handler-level tests cover HEAD allowed under `method:HEAD`, denied under `method:GET`, reverse case, and redirect method. | `aegis/tools.py`, `aegis/tools_active.py`, `aegis/runner.py`, `tests/test_tools.py` |
| SEC-4 / A-05 / P-04 | Release tarball includes only tracked files at HEAD; untracked non-ignored files mark the tree dirty (refused without `--allow-dirty`; listed in `untracked_files`). Tests cover an untracked secret-like file and `dirty` flag. | `scripts/build_release.py`, `tests/test_release_artifacts.py` |
| SEC-5 / A-07 | Threat model row 16 and residual table match V2-03/V2-04; section 3a moved before section 4 so headings are 1,2,3,3a,4,5; live-PG gap recorded; `no fencing token`/`has no seccomp` stale claims removed from README/threat model. | `docs/THREAT_MODEL.md`, `README.md` |
| A-02 | Worker heartbeat sets a shared lost-lease event when renew fails; `_check_lease()` runs before dispatch, before/after scan, before each objective and before each broker action (`AgentContext.lease_check` → `agents._perform`), and `run_scan` accepts `lease_check`. Stale errors are no longer swallowed in `_handle_run`. Tests cover mid-run renew failure stopping further work. | `aegis/worker.py`, `aegis/runner.py`, `aegis/agents.py`, `tests/test_job_fence.py` |
| A-04 / SEC-8 | `EventBus.subscribe_durable` wires `DurableOutboxConsumer` into the relay pump; receipts have bounded auto-retry, stale `STARTED` lease reclaim, and `retry()`/`retry_outbox_receipt` for operator recovery. Tests cover crash-after-claim recovery, retry after failure, and no rerun after DONE. | `aegis/outbox.py`, `aegis/pgstore.py`, `migrations/0002_job_fence.sql`, `tests/test_job_fence.py` |
| A-06 / P-08 | CI Python job installs pinned `cryptography==44.0.0` and runs the native crypto parity tests; local runs still skip cleanly when the package is absent. | `.github/workflows/ci.yml` |
| P-03 | Control-plane image copies the whole `migrations/` directory; `main.go` applies sorted `*.sql` files (0001 then 0002), keeping the single-file env override; Kubernetes configmap includes both; static tests assert 0002 is shipped. | `deploy/docker/controlplane.Dockerfile`, `deploy/k8s/01-configmap.yaml`, `controlplane/cmd/aegis-controlplane/main.go`, `deploy/README.md`, `tests/test_deploy_manifests.py` |
| A-10 | Repro wording fixed: deterministic source tarball; SBOM/manifest timestamps pinned by `SOURCE_DATE_EPOCH`; test builds twice with fixed epoch and compares bytes. | `scripts/build_release.py`, `docs/RELEASE.md`, `tests/test_release_artifacts.py` |
| P-06 | `docs/RELEASE.md` records the V2-06 cap: locally verified vs CI-only/unverified vs real-host drills. Trackers updated by orchestrator after re-review. | `docs/RELEASE.md`, `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md` |
| P-07 | Draft release body uses `scripts/render_release_notes.py` + `docs/releases/TEMPLATE.md` (version, commit, CI run URL, verification/unverified sections), not `docs/RELEASE.md`. Static test enforces `--notes-file` is not `docs/RELEASE.md`. | `.github/workflows/release.yml`, `scripts/render_release_notes.py`, `docs/releases/TEMPLATE.md`, `docs/RELEASE.md`, `tests/test_release_artifacts.py` |

## Low findings

| ID | Fix | Files |
|---|---|---|
| SEC-6 | Seccomp tables add syscalls 428–433, `clone3` returns `ENOSYS`, and `clone` with namespace flags is denied; table test checks documented syscalls; seccomp install+exec test still passes. Blocked-syscall behavior not adversarially profiled (labeled). | `aegis/sandbox.py`, `tests/test_sandbox.py`, `docs/THREAT_MODEL.md` |
| SEC-7 | Broad `except TypeError` fence fallbacks in worker replaced by one-time signature inspection; test proves `TypeError("boom")` from a fence-aware store does not trigger an unfenced retry, while a legacy store still works. | `aegis/worker.py`, `tests/test_job_fence.py` |
| SEC-9 | New AEAD encryptions (including `rekey`) write the versioned `AEGIS2` pure/native label by default; legacy `AEGIS1` emit only on explicit request and still verifies. Tests updated to assert labels and tamper behavior without weakening checks. | `aegis/crypto.py`, `aegis/evidence.py`, `tests/test_crypto*.py`, `tests/test_evidence_encryption.py`, `tests/test_worker.py` |
| SEC-10 | Forge refuses to replay a closed draft PR (`PR_CLOSED`) and deletes a branch only when the current call created it. Loopback-fake tests added. | `aegis/forge.py`, `tests/test_forge.py` |
| A-09 | CLI supports `evidence verify --previous-key` and `evidence rekey --dir DIR --key OLD --new-key NEW`; end-to-end CLI rotation test added. | `aegis/cli.py`, `tests/test_cli_v2.py`, `README.md` |
| P-09 | SBOM: scoped npm purls percent-encoded, root `dependsOn` populated, container `aegis:source` records the parsed file, `SHA256SUMS` covers `manifest.sig` and `release-key.json`. Tests added. | `scripts/build_release.py`, `tests/test_release_artifacts.py` |
| P-10 | README Tests block adds native crypto, release build/verify, clean-install and E2E commands; `docs/RELEASE.md` verify example uses a trusted public key. | `README.md`, `docs/RELEASE.md` |
| P-11 | `deploy/README.md` separates verified-here (Python/static release tests) from not-run-here (Docker/Kind/Playwright/console build) and references `docs/RELEASE.md`. | `deploy/README.md` |
| P-12 | Live-adapter workflow moves the Neo4j URI to `secrets.AEGIS_LIVE_NEO4J_URI`; script rejects userinfo in Neo4j URIs. Tests added. | `.github/workflows/live-adapters.yml`, `scripts/live_adapter_smoke.py`, `tests/test_release_artifacts.py` |

## Orchestrator wiring

- `aegis/agents.py`: `AgentContext.lease_check`; `_perform` calls it before creating the action.
- `aegis/runner.py`: `run_scan(..., lease_check=None)`; checked before each objective role and passed to `AgentContext`.
- `aegis/worker.py` already passes `lease_check` to `scan_fn` when accepted, so stale attempts now stop mid-scan before further broker actions.
- Trackers in `docs/ROADMAP_V2.md` and `docs/EXPERTS_V2.md` updated to the round status.

## Checks run

- `python3 -m unittest discover -s tests -t .` → `Ran 870 tests in 264.941s`, `OK (skipped=12)`, exit 0.
- `(cd controlplane && GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test -count=1 ./...)` → all packages `ok`, exit 0.
- `go vet ./...` in `controlplane/` → exit 0.
- Targeted fixer runs: `tests.test_job_fence tests.test_worker tests.test_outbox tests.test_forge tests.test_pgstore tests.test_remediation` → 91 tests OK (8 skipped). Crypto/scope/sandbox/tools/CLI set → 343 tests OK (2 skipped). `tests.test_release_artifacts tests.test_deploy_manifests` → 57 tests OK (1 skipped).

## Not verified here

- Live PostgreSQL 16 + pgvector execution of `migrations/0002_job_fence.sql`, fence checks, side-effect ledger and outbox receipt SQL (skipped locally; CI postgres job runs `tests.test_job_fence`).
- Native `cryptography` backend parity (package absent locally; CI installs pinned wheel).
- Rootless podman / gVisor runner (binaries absent); adversarial seccomp blocked-syscall profiling.
- Docker/Compose smoke, kind/Kubernetes, Playwright browser E2E, GitHub Actions workflows, live adapters (OpenAI/Anthropic/GitHub/Neo4j), release signing secret in Actions.
- Console typecheck/test/build (no `console/node_modules` here).
