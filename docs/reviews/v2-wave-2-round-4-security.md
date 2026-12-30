# Wave 2 — Round 4 — Security Architecture Critic

Date: 2026-12-30. Reviewer: fresh Security Architecture Critic (did not implement or fix
Wave 2). Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06 after the round-3 fix
record (`docs/reviews/v2-wave-2-round-3-fixes.md`). This review checks SEC3-1 and the
round-3 low notes, re-checks earlier Security findings, and looks for new defects.

Commands run:
- `git status --short`, targeted reads of `aegis/runner.py`, `aegis/agents.py`,
  `aegis/worker.py`, `scripts/build_release.py`, `tests/test_job_fence.py`,
  `tests/test_release_artifacts.py`, `docs/THREAT_MODEL.md`, `README.md`,
  `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md`.
- Targeted: `python3 -m unittest tests.test_job_fence.RealRunnerLeaseLossTests tests.test_release_artifacts.ReleaseVerificationAndVersionGrammarTests`
  → `Ran 10 tests`, `OK`.
- Full: `python3 -m unittest discover -s tests -t .` → `Ran 886 tests in 191.775s`,
  `OK (skipped=12)`, exit 0.
- Go: `(cd controlplane && GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test -count=1 ./...)`
  → all packages `ok`, exit 0.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Trust boundaries and policy bypass | 8/10 | Port/protocol/method scope is enforced in policy, egress and all handlers; no new bypass found. |
| Crypto and key handling | 8/10 | Release verification fails closed for unsigned manifests, untrusted keys and path-escaping names; rotation updates persisted records safely. |
| Sandbox isolation | 7/10 | Seccomp table and namespace clone filtering are present; blocked-syscall behavior and rootless/gVisor remain unverified and labeled. |
| Job fencing and idempotency | 8/10 | Fence tokens, lost-lease stop and idempotency ledger are solid; output publication is lease-checked before publish and before manifest write (SEC3-1 fixed). |
| Supply chain and release | 8/10 | Workflow injection, untracked files, unsigned-manifest bypass, bundled-key errors and verify path escape are fixed; CI runs remain unverified here. |
| Threat-model and security docs | 8/10 | Threat model, README, charter and mapping match implementation; residual outbox note and unverified items recorded. |
| Evidence rotation and integrity | 8/10 | `rekey(store=...)` and CLI `--store`/`--store-dsn` update persisted records with tenant/engagement/hash checks and fail-closed mismatches. |
| Auth, RBAC and tenancy | 8/10 | No weakening of control-plane auth/RBAC or tenancy; changes are additive. |

## 2. Round-3 finding disposition

| ID | Status | Evidence |
|---|---|---|
| SEC3-1 (Medium) | Fixed | `aegis/runner.py:563-688`: `_write_outputs` accepts `lease_check`; it calls it after staging/bundle export immediately before the publication loop (`:666-668`) and again before `run-manifest.json` (`:676-678`). On any exception, `stage_dir` is removed, the lease check is re-run, and the lease error is re-raised so no failed manifest is written (`:679-690`). `_finalize` passes `_leased` (`:1181`), and `run_scan` returns `status=failed, exit=1, error=STALE_FENCE_TOKEN` without state/output writes when `lease_lost` is set (`:1349-1356`). New `test_real_run_scan_lease_loss_during_output_staging_preserves_existing_outputs` (`tests/test_job_fence.py:1291`) uses real `run_scan`: the lease flips after staging/bundle export (behind the `_finalize` entry check); a pre-existing `report.md`, `findings.json`, `run-manifest.json` and `evidence-bundle/` stay byte-identical and no `.staging-*` dir remains. |
| SEC3 L-1 | Fixed | `scripts/build_release.py` `_safe_release_path` rejects absolute, NUL and escaping (`../`) names for both `SHA256SUMS` and `manifest.json` artifacts before hashing; `test_verify_rejects_path_escape_names` (`tests/test_release_artifacts.py:995`) passes with valid outside digests and requires clean JSON failure. |
| SEC3 L-2 | Fixed | `docs/THREAT_MODEL.md:70` row 22 records the durable-outbox head-of-line residual and that no shipped service calls `subscribe_durable` yet. |
| SEC3 L-3 | Fixed | `aegis/runner.py:868-869`: `_denied()` calls `_leased()` before writing any denial event/state/manifest. |
| SEC3 L-4 | Labeled | Seccomp blocked-syscall behavior and rootless/gVisor remain labeled unverified in `docs/THREAT_MODEL.md` and `README.md`. |
| Earlier findings | Still fixed | Round-1/2/3 checks pass in the full suite: workflow env-only inputs (no `${{ }}` in `run:`), trusted-key/unsigned fail-closed verification, untracked-file dirty refusal, method-aware egress checks, signature-based worker fence handling, closed-draft PR refusal, `AEGIS2` default / `AEGIS1` legacy verification, durable outbox receipts/retry, `rekey(store=...)`. |

## 3. Findings

No Blocker, High or Medium findings.

## 4. Low notes (optional; not blocking)

- **L-1 — Small TOCTOU between the pre-publication check and the manifest check.** If the lease is lost after the check at `aegis/runner.py:666-668` succeeds but before `os.replace` completes, the report files and bundle are replaced; the second check at `:676-678` then fails before the manifest is written and the attempt returns `STALE_FENCE_TOKEN`. The window is small and the manifest is not committed, but an atomic directory swap would close it completely. Keep as a residual note.
- **L-2 — Live PostgreSQL, native `cryptography`, podman/gVisor and adversarial seccomp remain unverified here** (tests skip locally and run in CI or need binaries absent from this VM). Keep the labels in README/threat model.

## 5. What was NOT verified

- **Live PostgreSQL 16 + pgvector.** No server or `psycopg` here; `migrations/0002_job_fence.sql`, fencing SQL, side-effect ledger, outbox receipt SQL and `--store-dsn` rekey were not executed. `tests.test_job_fence` PG classes skip; CI postgres job runs them.
- **Native `cryptography` backend.** Package absent; parity tests skip here; CI installs a pinned wheel.
- **Rootless podman / gVisor.** Binaries absent; only builders and fail-closed paths tested.
- **Seccomp blocked-syscall behavior / adversarial escape testing.** Not performed.
- **Docker builds, Compose smoke, kind/Kubernetes, Playwright browser E2E, GitHub Actions workflows.** Not run here (no Docker/kind/browser/node_modules); checked statically and through Python tests only. Release signing secret, attestation and `gh release create` were not executed.
- **Live GitHub draft PR creation/retry, live OpenAI/Anthropic/Neo4j checks.** Not run; forge idempotency is tested against the loopback fake and local git only.
- **Console typecheck/test/build.** Not run (`console/node_modules` absent).

## 6. Verdict

**NO FURTHER REQUIRED CHANGES**

All Blocker/High/Medium Security findings from rounds 1–3 are fixed and verified in this tree. Optional low notes remain (small publication TOCTOU window; CI/host-only verifications labeled unverified).
