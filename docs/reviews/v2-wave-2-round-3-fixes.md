# Wave 2 — Round 3 — Fix record

Date: 2026-12-30. Scope: fixes for round-3 findings in
`docs/reviews/v2-wave-2-round-3-{security,assurance,product}.md`.
Round-3 verdicts: Security `CHANGES REQUIRED` (1 Medium, 4 low notes); Assurance
`NO FURTHER REQUIRED CHANGES` (4 low notes); Product `NO FURTHER REQUIRED CHANGES`
(4 low notes).

## Medium findings

| ID | Fix | Files |
|---|---|---|
| SEC3-1 | `_write_outputs` now accepts `lease_check` and calls it immediately before publishing reports/bundle and again before writing `run-manifest.json`; `_finalize` passes `_leased`. If a lease check fails inside `_write_outputs`, the staging dir is removed, the lease error is re-raised (no failed manifest is written), `run_scan` observes `lease_lost` and returns `status=failed, exit=1, error=STALE_FENCE_TOKEN` without writing state or outputs. Added `test_real_run_scan_lease_loss_during_output_staging_preserves_existing_outputs` using real `run_scan`: lease flips after staging/bundle export (behind the `_finalize` entry check); a pre-existing `report.md`, `findings.json`, `run-manifest.json` and `evidence-bundle/` stay byte-identical and no staging dir remains. | `aegis/runner.py`, `tests/test_job_fence.py` |

## Low notes addressed

| ID | Fix | Files |
|---|---|---|
| SEC3 L-1 | `build_release.py --verify` rejects absolute or escaping (`../`) file names in `SHA256SUMS` and `manifest.json` artifacts before hashing (`_safe_release_path`). Test adds escaping names with valid outside digests and requires clean JSON failure. | `scripts/build_release.py`, `tests/test_release_artifacts.py` |
| SEC3 L-2 | Threat-model row 22 records the durable-outbox head-of-line residual and that no shipped service calls `subscribe_durable` yet. | `docs/THREAT_MODEL.md` |
| SEC3 L-3 | `_denied()` calls `_leased()` before writing any denial state/manifest, so a stale worker cannot write a denied manifest. | `aegis/runner.py` |
| SEC3 L-4 | Seccomp blocked-syscall behavior and rootless/gVisor remain labeled unverified. | `docs/THREAT_MODEL.md`, `README.md` |
| Assurance low notes | Wave trackers updated (round status, 886 tests, V2-06 cap); README test count 886 (12 skipped); v0.1 addendum manifest-limitations phrase updated to the current scope wording. | `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md`, `README.md`, `docs/ARCHITECTURE_MVP_ADDENDUM.md` |
| Product low notes | Trackers updated with the V2-06 cap; release-notes template no longer uses unexpanded `<...>` placeholders; `deploy/README.md` "Honest limitations" now matches the rekey CLI and documented backup/restore procedures; README notes where to get `release.pub.json`. | `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md`, `docs/releases/TEMPLATE.md`, `deploy/README.md`, `README.md` |

## Checks run

- Targeted: `tests.test_job_fence tests.test_worker tests.test_release_artifacts tests.test_e2e` → 113 tests OK (1 skipped).
- Full: `python3 -m unittest discover -s tests -t .` → `Ran 886 tests in 186.906s`, `OK (skipped=12)`, exit 0.
- Go: `go test -count=1 ./...` (controlplane, clean Go 1.23.4 toolchain) → all packages `ok`.

## Not verified here

- Live PostgreSQL 16 + pgvector execution (`tests.test_job_fence` PG classes skip; CI postgres job runs them); `--store-dsn` rekey persistence.
- Native `cryptography` parity (CI installs pinned wheel).
- Rootless podman/gVisor; adversarial seccomp blocked-syscall profiling.
- Docker/Compose smoke, kind/Kubernetes, Playwright browser E2E, GitHub Actions runs, live adapters (OpenAI/Anthropic/GitHub/Neo4j), release signing secret in Actions.
- Console typecheck/test/build (`console/node_modules` absent).
