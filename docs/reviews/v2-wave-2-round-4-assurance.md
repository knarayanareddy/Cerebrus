# Wave 2 — Round 4 — Correctness & Assurance Critic

Date: 2026-12-30. Reviewer: fresh Correctness & Assurance Critic (did not implement or
fix Wave 2). Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06 after the round-3
fix record (`docs/reviews/v2-wave-2-round-3-fixes.md`). Checks all round-3 fixes and
earlier Assurance findings, and looks for new correctness defects.

Commands run:
- `git status --short`; inspected `aegis/runner.py`, `aegis/agents.py`, `aegis/worker.py`,
  `aegis/report.py`, `scripts/build_release.py`, `tests/test_job_fence.py`,
  `tests/test_release_artifacts.py`, `docs/THREAT_MODEL.md`, `docs/ROADMAP_V2.md`,
  `docs/EXPERTS_V2.md`, `docs/ARCHITECTURE_MVP_ADDENDUM.md`, `README.md`,
  `docs/releases/TEMPLATE.md`, `deploy/README.md`.
- `python3 -m unittest discover -s tests -t .` → `Ran 886 tests in 160.021s`,
  `OK (skipped=12)`, exit 0.
- Targeted: `tests.test_job_fence.RealRunnerLeaseLossTests` +
  `tests.test_release_artifacts.ReleaseVerificationAndVersionGrammarTests` → 10 tests OK.
- `(cd controlplane && GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test -count=1 ./...)`
  → all packages `ok`, exit 0.
- Doc greps for stale limitation strings and threat-model headings.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Job fencing, side-effect and outbox idempotency | 9/10 | Round-3 SEC3-1 fixed: `_write_outputs` checks the lease before publication and before the manifest write, re-raises lease loss without writing a failed manifest, and `run_scan` returns `STALE_FENCE_TOKEN` without state/output writes. |
| Evidence rotation and persistence | 8/10 | Round-2 rekey persistence fix intact; SQLite path tested, PostgreSQL `--store-dsn` path unverified here. |
| Crypto, scope and sandbox correctness | 8/10 | Versioned labels, legacy read path, scope method checks and sandbox fail-closed paths intact; native crypto, rootless/gVisor and blocked-syscall behavior remain unverified here. |
| Release verification and provenance | 8/10 | Unsigned manifests fail closed, trusted-key checks, path-escape rejection in `SHA256SUMS`/artifact names and deterministic tarball/SBOM timestamps are covered by tests. |
| Docs, trackers and honesty | 8/10 | README test count 886 (12 skipped) matches the run; trackers carry the round-4 status and V2-06 cap; threat-model headings are `1,2,3,3a,4,5`; no stale `no port scope`/`no fencing token`/`no seccomp` claims remain in current docs (the v0.1 addendum quotes the old phrase only as history). |
| Test quality | 8/10 | New regression tests use real `run_scan` and pre-existing outputs; no `inspect.getsource` assertions remain; no existing test weakened. |

## 2. Round-3 finding disposition

| ID | Status | Evidence |
|---|---|---|
| SEC3-1 (Medium) | Fixed | `aegis/runner.py:667-677` checks `lease_check` immediately before the publication loop and again before writing `run-manifest.json`; `_finalize` passes `_leased` (`:1181`). The `_write_outputs` exception branch (`:680-691`) re-checks the lease, removes `stage_dir`, skips the failed manifest and re-raises the lease error; `run_scan`'s outer handler (`:1350`) returns `status=failed, exit=1, error=STALE_FENCE_TOKEN` when `lease_lost` is set. `test_real_run_scan_lease_loss_during_output_staging_preserves_existing_outputs` (`tests/test_job_fence.py:1291`) flips the lease after bundle export and asserts pre-existing `report.md`, `findings.json`, `run-manifest.json` and `evidence-bundle/` are byte-identical and no staging dir remains. |
| SEC3 L-1 | Fixed | `scripts/build_release.py:484-495` adds `_safe_release_path`; checksum and artifact loops reject absolute/escaping names. `test_verify_rejects_path_escape_names` (`tests/test_release_artifacts.py:995`) proves valid outside digests with `../outside.txt` still fail with clean JSON errors. |
| SEC3 L-2 | Fixed | `docs/THREAT_MODEL.md:70` row 22 records the poisoned-receipt head-of-line residual and that no shipped service calls `subscribe_durable` yet. |
| SEC3 L-3 | Fixed | `aegis/runner.py:869` calls `_leased()` at the start of `_denied()`. |
| SEC3 L-4 | Still unverified (labeled) | Seccomp blocked-syscall behavior and rootless/gVisor were not run here; labels retained in README and threat model. |
| Round-3 Assurance/Product low notes | Fixed | Trackers updated (`docs/EXPERTS_V2.md` round 4, `docs/ROADMAP_V2.md` 886 tests and V2-06 cap); README says 886 tests (12 skipped); v0.1 addendum phrase updated; release-notes template has no unexpanded `<...>` placeholders; `deploy/README.md` limitations match the rekey CLI and documented backup/restore procedures; README notes where `release.pub.json` comes from. |
| Earlier Assurance findings (A-01..A-10, A2-01..A2-05, SEC2-2, SEC2-3) | Still fixed | Confirmed by code inspection and the full suite; no regression found. |

## 3. Findings

No Blocker, High or Medium findings.

## 4. Low notes (optional; not blocking)

- **L-1 — Output publication race window.** Between the check at `aegis/runner.py:667`
  and the second check at `:676`, report files and `evidence-bundle/` are replaced. A
  lease loss that lands exactly in that tiny window can leave stale report files (the
  manifest write is still blocked). This is the minimum race left after staging and is
  far narrower than the original finding; acceptable for Wave 2, revisit with atomic
  output-directory swap in a later hardening wave if needed.
- **L-2 — `_write_outputs` failed-manifest path on non-lease errors.** On an output
  write error that is not a lease loss, the existing behavior still writes a FAILED
  manifest after removing `stage_dir`; that is unchanged v1.0 behavior and is fenced at
  the job layer.
- **L-3 — Historical phrase.** `docs/ARCHITECTURE_MVP_ADDENDUM.md:222` quotes the old
  v0.1 `"host scope only, no port scope"` wording inside a parenthetical that says it
  was updated. It is clearly historical, not a current claim.

## 5. What was NOT verified

- **Live PostgreSQL 16 + pgvector.** No server or `psycopg` in this VM; `PgFenceTests`,
  `migrations/0002_job_fence.sql`, fencing SQL, side-effect ledger and outbox receipt
  SQL were not executed. The CI `postgres` job runs `tests.test_job_fence`.
- **Native `cryptography` backend.** Package absent; parity tests skip here; CI
  installs pinned `cryptography` and runs them.
- **Rootless podman / gVisor.** Binaries absent; only builders and fail-closed paths
  tested.
- **Seccomp blocked-syscall behavior / adversarial escape testing.** Not performed.
- **Docker builds, Compose smoke, kind/Kubernetes, Playwright browser E2E, GitHub
  Actions workflows, release signing secret in Actions.** Not run here; checked
  statically and through Python tests only. Upgrade/rollback/backup/restore drills were
  not executed.
- **Live GitHub draft PR creation/retry, live OpenAI/Anthropic/Neo4j checks.** Not run;
  forge idempotency is tested against the loopback fake and local git only.
- **Console typecheck/test/build.** Not run (`console/node_modules` absent).

## 6. Verdict

**NO FURTHER REQUIRED CHANGES**
