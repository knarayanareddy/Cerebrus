# Wave 2 — Review loop summary

Date: 2026-12-30. Wave 2 items: V2-03 (job fencing and idempotent side effects),
V2-04 (crypto, sandbox, evidence encryption, port/protocol/method scope),
V2-06 (full-stack, browser, release engineering).

## Verdict

**Closed at round 4.** All three fresh critics returned
`NO FURTHER REQUIRED CHANGES` (optional low notes only):

- `docs/reviews/v2-wave-2-round-4-security.md`
- `docs/reviews/v2-wave-2-round-4-assurance.md`
- `docs/reviews/v2-wave-2-round-4-product.md`

Loop history:

| Round | Security | Assurance | Product | Fix record |
|---|---|---|---|---|
| 1 | CHANGES REQUIRED (1 High, 4 Medium, 5 Low) | CHANGES REQUIRED (1 High, 6 Medium, 3 Low) | CHANGES REQUIRED (2 High, 6 Medium, 4 Low) | `v2-wave-2-round-1-fixes.md` |
| 2 | CHANGES REQUIRED (1 High, 2 Medium, 3 Low) | CHANGES REQUIRED (2 Medium, 2 Low) | CHANGES REQUIRED (2 Medium, 5 Low) | `v2-wave-2-round-2-fixes.md` |
| 3 | CHANGES REQUIRED (1 Medium, 4 Low) | NO FURTHER REQUIRED CHANGES (4 Low) | NO FURTHER REQUIRED CHANGES (4 Low) | `v2-wave-2-round-3-fixes.md` |
| 4 | NO FURTHER REQUIRED CHANGES | NO FURTHER REQUIRED CHANGES | NO FURTHER REQUIRED CHANGES | — |

## What Wave 2 delivered

- **V2-03:** `migrations/0002_job_fence.sql` adds monotonic `fence_token`,
  `job_side_effects` and `outbox_deliveries`. `aegis/pgstore.py` bumps the token on
  claim/reclaim/retry and rejects stale writes with `StaleFenceError`; worker heartbeat
  sets a lost-lease event and `run_scan`/agents stop before further objectives, broker
  actions, output publication and manifest writes. `aegis/forge.py` returns the same
  draft PR on retry, refuses closed drafts and deletes only branches it created.
  `aegis/outbox.py` adds durable receipts with bounded retry, stale-`STARTED` reclaim
  and `EventBus.subscribe_durable`. Control plane carries `fence_token` and bumps it on
  retry.
- **V2-04:** optional lazy native `cryptography` backend with versioned labels
  (`AEGIS2` default; legacy `AEGIS1` still verifies), evidence rotation
  (`EvidenceStore.rekey`, CLI `evidence rekey --store/--store-dsn`,
  `verify --previous-key`), optional scope entries for port/protocol/HTTP method
  enforced in policy and egress for each request and redirect, library-only opt-in
  seccomp-bpf profile and rootless podman/gVisor runner, and updated threat model.
- **V2-06:** CI jobs for images, Compose smoke, kind, Playwright E2E and native crypto;
  standalone Playwright suite with a loopback fake control plane; release builder with
  tracked-only tarball, SBOM, draft-only signed release workflow, trusted public-key
  verification (unsigned and bundled-key checks fail closed unless explicitly allowed),
  release-notes template/renderer, clean-install reproduction check and `docs/RELEASE.md`.

## Verification evidence in this VM

- `python3 -m unittest discover -s tests -t .` → `Ran 886 tests`, `OK (skipped=12)`, exit 0.
- Targeted release/deploy/pin tests: 68 tests OK (1 skipped).
- Go control plane: `go test -count=1 ./...` → all packages `ok` (clean Go 1.23.4 toolchain);
  `go vet ./...` and `go build ./...` passed in fix round 1.
- Release build/verify, tamper/trusted-key tests, SBOM checks, deterministic tarball under
  `SOURCE_DATE_EPOCH`, and clean-install reproduction ran locally.

## Caps and residual risks (recorded, not hidden)

- **V2-06 is not fully done.** Docker image builds, Compose smoke, kind/Kubernetes,
  Playwright browser E2E and GitHub Actions runs were **not executed here**; they are
  CI-only until a CI run passes. Upgrade, rollback, backup and restore drills require a
  real host and were not run. `docs/RELEASE.md` records this cap.
- **V2-03 PostgreSQL paths are CI-only here.** `migrations/0002_job_fence.sql`, fencing
  SQL, side-effect ledger and outbox receipt SQL are tested in `tests.test_job_fence`
  (`PgFenceTests`), which skip locally without PostgreSQL/`psycopg`; the CI `postgres`
  job runs them. Live GitHub draft PR retry is tested against the loopback fake only.
- **V2-04 native crypto and stronger isolation are unverified here.** Native
  `cryptography` parity tests skip locally (CI installs a pinned wheel); rootless
  podman/gVisor binaries are absent; seccomp profile install and a normal command passed,
  but blocked-syscall behavior was not adversarially profiled. Seccomp/rootless are
  library-only opt-in and no shipped caller enables them yet.
- **Residual low notes:** a tiny TOCTOU window remains between the last lease check and
  the output publication/manifest write; a poisoned durable outbox receipt can block the
  relay head-of-line until `retry()` or an operator step; no shipped service calls
  `subscribe_durable` yet; R0/R1 parsers still run in-process.

Waves 3–4 (autonomous planner/workers, real semantic memory, recording proxy/browser/
real tools, proof/autofix, public benchmarks, identity/tenancy, adversarial testing,
scale drills) remain not started. Wave 1 is committed and pushed (`3a4a27bb`); Wave 2
changes were not committed at the time of this record.
