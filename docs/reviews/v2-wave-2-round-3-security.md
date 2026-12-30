# Wave 2 — Round 3 — Security Architecture Critic

Date: 2026-12-30. Reviewer: fresh Security Architecture Critic (did not implement or fix
Wave 2). Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06 after the round-2 fix
record (`docs/reviews/v2-wave-2-round-2-fixes.md`). This review checks every round-2
Security finding and looks for new defects.

Commands run:
- `git status --short`, targeted reads of `scripts/build_release.py`, `aegis/runner.py`,
  `aegis/agents.py`, `aegis/evidence.py`, `aegis/outbox.py`, `aegis/cli.py`, `aegis/worker.py`,
  `aegis/crypto.py`, `.github/workflows/{ci,release,live-adapters}.yml`, `docs/RELEASE.md`,
  `docs/THREAT_MODEL.md`, `README.md`, `tests/test_job_fence.py`, `tests/test_release_artifacts.py`.
- `python3 -m unittest discover -s tests -t .` → `Ran 884 tests in 161.329s`,
  `OK (skipped=12)`, exit 0.
- `(cd controlplane && GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test -count=1 ./...)`
  → all packages `ok`, exit 0.
- `grep -rnE "no fencing token|no port scope|has no seccomp|no seccomp/AppArmor"` over
  README, AGENTS, `aegis/runner.py`, `aegis/report.py`, and current docs → only the
  accurate `docs/PRODUCT_CHARTER.md:68` sentence ("default namespace sandbox ... has no
  seccomp; an opt-in library-only seccomp-bpf profile...").

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Trust boundaries and policy bypass | 8/10 | Port/protocol/method scope is enforced in policy, egress and all handlers; no new bypass found. |
| Crypto and key handling | 7/10 | Release verification now fails closed on unsigned manifests and labels self-consistency checks; key trust and rotation are sound for the tested paths. |
| Sandbox isolation | 7/10 | Seccomp table and namespace clone filtering expanded; blocked-syscall behavior and rootless/gVisor remain unverified here. |
| Job fencing and idempotency | 6/10 | Fence tokens, lost-lease stop and idempotency ledger are solid, but lease loss during `_write_outputs` still publishes stale run outputs (SEC3-1). |
| Supply chain and release | 8/10 | Workflow injection, untracked files, unsigned-manifest bypass and bundled-key errors are fixed; path-name containment in `--verify` is a low hardening gap. |
| Threat-model and security docs | 8/10 | Threat model, README, charter and mapping match implementation; unverified items are labeled. |
| Evidence rotation and integrity | 8/10 | `rekey(store=...)` and CLI `--store`/`--store-dsn` update persisted records with tenant/engagement/hash checks and fail-closed mismatches. |
| Auth, RBAC and tenancy | 8/10 | No weakening of control-plane auth/RBAC or tenancy; changes are additive. |

## 2. Round-2 finding disposition

| ID | Status | Evidence |
|---|---|---|
| SEC2-1 (High) | Fixed | `scripts/build_release.py:513-575` fails closed for unsigned manifests by default; with `--public-key` or `--key` it errors ("trusted key cannot authenticate an unsigned release"); only `--allow-unsigned` returns `ok: true` with `signed: false`, `trusted_key: false` and a warning. `test_unsigned_release_fails_closed_and_opt_in_is_labeled` covers no-key, public-key, private-key and opt-in cases. |
| SEC2-2 (Medium) | **Partially fixed** | `run_scan` now wraps `lease_check` in `_leased()` (`aegis/runner.py:738-746`), calls it before each objective role and passes it to `AgentContext` (`agents._perform` before each broker action), and calls it at the start of `_finalize` (`:1150`). `RealRunnerLeaseLossTests` proves stop before first action, mid-run and at `_finalize` entry. But `_write_outputs` has no lease check, so lease loss during report/bundle staging and before publication still writes stale output files — see SEC3-1. |
| SEC2-3 (Medium) | Fixed | `EvidenceStore.rekey(..., store=...)` updates persisted `evidence` records with `_persist_rekeyed` tenant/engagement/hash guard (`REKEY_STORE_RECORD_MISMATCH`); CLI `evidence rekey` accepts `--store`/`--store-dsn` and reports `store_updated`. Tests in `tests/test_evidence_encryption.py` and `tests/test_cli_v2.py` cover legacy AEGIS1 persisted record, new-key read, old-key failure, meta tamper and mismatch. README/threat model document `--store`/`--store-dsn` and the fail-closed behavior without a store. |
| SEC2 low 1 | Fixed (residual documented) | `EventBus.pump` processes every durable consumer before failing an item (`aegis/outbox.py:195-230`); one consumer's error no longer starves siblings. Head-of-line blocking by a poisoned receipt is documented in the comment as a residual risk. |
| SEC2 low 2 | Fixed | Bundled key parsing is inside the `try` block (`scripts/build_release.py:547-566`); `test_malformed_bundled_key_returns_clean_json_error` covers it. |
| SEC2 low 3 | Still unverified (labeled) | Seccomp blocked-syscall behavior and rootless/gVisor were not executed here; threat model keeps the unverified label. |
| PR2-02 | Fixed | README, `docs/THREAT_MODEL.md`, `docs/PRODUCT_CHARTER.md` and `docs/UPSTREAM_MAPPING.md` call seccomp-bpf and rootless podman/gVisor library-only opt-in and state no shipped caller enables them. |

## 3. Findings

### SEC3-1 (Medium) — Lease loss during `_write_outputs` still publishes stale run outputs

- Files: `aegis/runner.py:1149-1185` (`_finalize`), `aegis/runner.py:539-698` (`_write_outputs`),
  `aegis/worker.py:464-465` (same `out_dir` on retry), `tests/test_job_fence.py:1263-1289`.
- Evidence:
  - `_finalize` calls `_leased()` once at line 1150, then `_ensure_coverage_terminal()` and
    `_write_outputs(...)`. `_write_outputs` has no lease-check parameter and no check before
    it replaces `report.md`, `findings.json`, `findings.sarif`, swaps `evidence-bundle/`,
    or writes `run-manifest.json` (`aegis/runner.py:664-673`).
  - The round-2 required fix said: "Call `lease_check()` at the start of `_finalize` **and
    before writing report/manifest/evidence-bundle outputs** (or pass it into
    `_write_outputs` and check before each write)". Only the entry check exists.
  - If the lease is lost while `_write_outputs` builds reports, hashes evidence and
    exports the bundle (which can take time for large evidence sets), the stale attempt
    still publishes all output files. The subsequent fenced `store.put` fails, but by
    then `report.md`, `findings.json`, `findings.sarif`, `evidence-bundle/` and
    `run-manifest.json` in the shared `out_dir` are already replaced. The outer exception
    handler does not set `lease_lost` (only `_leased()` does), so it even attempts its own
    failed-state writes (fenced, so they fail) after the files are published.
  - The regression test `test_real_run_scan_lease_loss_before_finalize_writes_no_outputs`
    flips the lease when `_finalize` is entered (all four roles done, report objective
    pending), so it never exercises lease loss after the entry check and before
    publication.
- Why it matters: a stale worker can still overwrite the operator-facing run manifest and
  report files, including those of a new attempt using the same `out_dir` on retry
  (`aegis/worker.py:464-465`). V2-03 and SEC2-2 require that a stale attempt not update
  run state after lease loss; fencing the database does not stop this filesystem write.
- Required fix:
  - Pass the lease check into `_write_outputs` (for example `lease_check: Callable[[], None] | None = None`)
    and call it immediately before the publication loop (`os.replace` of report files and
    `evidence-bundle/`, `:664-672`) and before writing `run-manifest.json` (`:673`), and
    before writing the failure manifest in the `except` branch (or propagate the lease
    error and skip the failed-manifest write when the lease is lost).
  - Prefer checking after the staging/bundle-export work and again immediately before
    the manifest write, so the race window is the minimum possible; if a check raises,
    remove `stage_dir` and do not replace any existing output file.
  - When the lease check fails inside `_write_outputs`, raise a lease-specific error and
    make `run_scan`'s outer handler set/observe `lease_lost` and skip all state/output
    writes, returning `status=failed, exit=1, error=STALE_FENCE_TOKEN` as it does for
    the other lease-loss paths.
  - Add a regression test using real `run_scan(..., lease_check=...)` where the lease
    flips on a later call (after the `_finalize` entry check, for example on the check
    before publication), asserting no `run-manifest.json`/`report.md`/`findings.json`/
    `findings.sarif`/`evidence-bundle` is created and any pre-existing output files in
    `out_dir` are unchanged.
- Acceptance check: a lease lost during output staging/bundle export (after the
  `_finalize` entry check) produces no new or overwritten output files, and the test
  proves it. The pre-existing `out_dir` files from a prior attempt are byte-identical.

## 4. Low notes (optional; not blocking)

- **L-1 — `--verify` does not confine artifact/checksum names to the release directory.**
  In `scripts/build_release.py:492-506`, `name` from `SHA256SUMS` and
  `artifact["name"]` from `manifest.json` are joined with `directory / name`. An
  attacker-supplied release set can use `../` or absolute paths to make the verifier hash
  files outside the directory (the verifier only compares hashes and does not print file
  contents, so this is Low). Reject names that are absolute or escape `directory.resolve()`
  before hashing, and add a test.
- **L-2 — Outbox head-of-line residual is only in a code comment.** The pump docstring
  notes that a poisoned receipt holds the relay head until `retry()` or an operator step
  (`aegis/outbox.py:211-215`), but `docs/THREAT_MODEL.md` row 16/22 and the residual table
  do not mention it. Add one line there when convenient so the residual is visible in
  the security document, not only in code.
- **L-3 — `_denied()` writes `run-manifest.json` without a lease check.** In `run_scan`,
  authorization failures after the worker's pre-scan `_check_lease()` write a DENIED
  manifest directly (`aegis/runner.py:882-913`) without calling `_leased()`. The window
  is small (no target traffic, only preflight) and the manifest is a denial record, so
  this is Low; calling `_leased()` before that write is a cheap hardening.
- **L-4 — Seccomp blocked-syscall behavior and rootless/gVisor remain unverified** here
  (no podman/runsc; profile install + normal command only). Keep the unverified labels.

## 5. What was NOT verified

- **Live PostgreSQL 16 + pgvector.** No server and no `psycopg` in this VM;
  `migrations/0002_job_fence.sql`, `fenced_job`, side-effect ledger and outbox receipt SQL
  were not executed. `tests.test_job_fence` PG classes skip here; the CI `postgres` job
  runs them. `--store-dsn` rekey persistence was not executed.
- **Native `cryptography` backend.** Package absent; parity tests skip here; CI installs
  a pinned wheel.
- **Rootless podman / gVisor.** Binaries absent; only builders and fail-closed paths
  tested.
- **Seccomp blocked-syscall behavior / adversarial escape testing.** Not performed.
- **Docker builds, Compose smoke, kind/Kubernetes, Playwright browser E2E, GitHub Actions
  workflows.** Not run here (no Docker/kind/browser/node_modules); checked statically and
  through Python tests only. Release signing secret, attestation and `gh release create`
  were not executed.
- **Live GitHub draft PR creation/retry, live OpenAI/Anthropic/Neo4j checks.** Not run;
  forge idempotency is tested against the loopback fake and local git only.
- **Console typecheck/test/build.** Not run (`console/node_modules` absent).
- **Evidence rotation against PostgreSQL run store.** SQLite path is tested; the
  PostgreSQL `--store-dsn` path was not run here.

## 6. Verdict

**CHANGES REQUIRED**

Fix SEC3-1 (Medium) before Wave 2 re-review. Round-2 finding SEC2-2 is partially fixed
(entry check added, publication-time check missing); all other round-2 Security findings
are resolved as verified above. L-1..L-4 are optional notes.
