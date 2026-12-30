# Wave 2 — Round 2 — Security Architecture Critic

Date: 2026-12-30. Reviewer: fresh Security Architecture Critic (did not implement or fix
Wave 2). Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06 after the round-1 fix
record (`docs/reviews/v2-wave-2-round-1-fixes.md`). This review checks every round-1
Security finding and looks for new defects.

Commands run:
- `git status --short`, `git diff --stat`, targeted reads of all changed security-relevant files.
- `python3 -m unittest discover -s tests -t .` → `Ran 870 tests in 272.400s`, `OK (skipped=12)`, exit 0.
- `(cd controlplane && GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test -count=1 ./...)` → all packages `ok`, exit 0.
- `grep -nE "no fencing token|has no seccomp|no port scope" README.md docs/THREAT_MODEL.md` → no matches (exit 1); `grep -n "^## " docs/THREAT_MODEL.md` → headings `1, 2, 3, 3a, 4, 5`.
- Reproduction 1 (`scripts/build_release.py --verify` on an unsigned manifest, with `--public-key`, with no key, and with `--allow-bundled-key`) — see SEC2-1.
- Reproduction 2 (legacy `AEGIS1` evidence rotated by `EvidenceStore.rekey`, then verifying the persisted old artifact record) — see SEC2-3.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Trust boundaries and policy bypass | 8/10 | Port/protocol/method scope is now enforced in policy, egress, and tool handlers; method is passed from all handlers. |
| Crypto and key handling | 7/10 | Versioned labels, legacy read, and lazy native backend are sound, but release verification accepts unsigned manifests as `ok: true`. |
| Sandbox isolation | 7/10 | Opt-in seccomp table now covers the new mount API and namespace clone flags; blocked-syscall behavior and rootless/gVisor remain unverified here. |
| Job fencing and idempotency | 7/10 | Fence checks, lost-lease stop and idempotency ledger are well structured; a stale attempt can still write run output files in `_finalize` before the fenced store write fails. |
| Supply chain and release | 6/10 | Workflow injection, untracked files and trusted-key review paths are fixed; unsigned-manifest verification bypass remains. |
| Threat-model and security docs | 8/10 | Row 16, section 3a placement, residual table and README claims match the implementation; live-PG/native/etc. gaps are labeled. |
| Evidence rotation and integrity | 6/10 | `AEGIS2` defaults, legacy verify and CLI rekey exist, but rotating legacy evidence breaks persisted run/store artifact records unless the operator manually rewrites them. |
| Auth, RBAC and tenancy | 8/10 | No weakening of control-plane auth/RBAC; migration wiring and job token exposure are additive and checked. |

## 2. Round-1 finding disposition

| ID | Status | Evidence |
|---|---|---|
| SEC-1 (High) | Fixed | `.github/workflows/release.yml` passes `REF_TYPE`, `REF_NAME`, `INPUT_VERSION` only via `env:`; the version is regex-validated before `GITHUB_ENV`; `_run_blocks` static test fails on `${{` in any `run:` block; `test_release_version_step_rejects_shell_injection` runs `v1.0.0$(id)`, backtick tag and `$(touch ...)` inputs under bash and asserts rejection with no file created. |
| SEC-2 (Medium) | **Incomplete** | Trusted `--public-key`, `--key`, fail-closed no-key and `--allow-bundled-key` paths work for *signed* manifests, and an attacker re-signing with a different key is rejected against the out-of-band key. But an **unsigned** manifest (`"signing": {"signed": false}`) skips the whole key/signature block and verifies `ok: true` — see SEC2-1. |
| SEC-3 (Medium) | Fixed | `aegis/tools.py:730,764` pass `method=method` to `check_url`/`check_redirect`; `aegis/tools_active.py:168,201,289,349` pass `method="GET"`; `aegis/runner.py:942` passes `method="GET"`; `aegis/policy.py` checks method with `check_url`; handler-level tests in `tests/test_tools.py`. |
| SEC-4 (Medium) | Fixed | `collect_files` uses `git ls-files --cached` only; untracked non-ignored files set `dirty` and refuse the build without `--allow-dirty`, are listed in `untracked_files`, and are never packaged (`scripts/build_release.py:100-115, 320-345`; `test_untracked_files_refused_and_never_packaged`). |
| SEC-5 (Medium) | Fixed | `docs/THREAT_MODEL.md` row 16 and residual table describe fence tokens, lost-lease stop, side-effect/outbox receipts, `AEGIS2`, rekey and CLI; section 3a moved before section 4; headings are `1,2,3,3a,4,5`; stale greps in README/THREAT_MODEL return nothing. |
| SEC-6 (Low) | Fixed | `aegis/sandbox.py` blocks 428–433 on both architectures, denies `clone3` with `ENOSYS` and `clone` with namespace flags; table/syntax test in `tests/test_sandbox.py`; seccomp install+exec test passes. Blocked-syscall behavior is still not adversarially profiled (labeled). |
| SEC-7 (Low) | Fixed | Worker fence keyword support decided once with `inspect.signature` (`aegis/worker.py:64-70, 267-270, 399-402`); no `except TypeError` unfenced retry remains; tests cover `TypeError("boom")` from a fence-aware store and a legacy store without the keyword. |
| SEC-8 (Low) | Fixed | `claim_outbox_receipt` reclaims stale `STARTED`/bounded `FAILED`, `retry_outbox_receipt` and `DurableOutboxConsumer.retry()` exist, and `EventBus.subscribe_durable` wires durable consumers into `pump`; tests cover crash-after-claim recovery, retry and no rerun after DONE. |
| SEC-9 (Low) | Fixed | `aead_encrypt` writes `AEGIS2` with `:v2:pure`/`:v2:native` by default; legacy `AEGIS1` only on explicit `algorithm="chacha20-poly1305"`; legacy fixtures verify; `rekey()` writes `AEGIS2`; label-flip tamper fails closed. |
| SEC-10 (Low) | Fixed | `GitHubDraftForge.create_draft_pr` refuses a closed existing PR (`PR_CLOSED`), reuses a branch left by an earlier attempt, and deletes a branch only when this call created it; loopback-fake tests added. |

## 3. Findings

### SEC2-1 (High) — Release verification accepts an unsigned manifest as `ok: true`, even with a trusted public key or no key

- File: `scripts/build_release.py:513-557` (`cmd_verify`), `docs/RELEASE.md` ("Verification and trust model").
- Evidence:
  - All key and signature checks are inside `if signing.get("signed"):` (line 513). When the manifest says `"signing": {"signed": false}`, the function skips every key requirement and returns `{"ok": true, ..., "trusted_key": false}` with exit code 0.
  - Reproduced with a hand-built unsigned release directory (manifest with empty `artifacts`, matching `SHA256SUMS`):
    - `--verify DIR --public-key <hex>` → `rc=0`, `{"ok": true, "trusted_key": false, ...}`
    - `--verify DIR` (no key at all) → `rc=0`, `{"ok": true, "trusted_key": false, ...}`
    - `--verify DIR --allow-bundled-key` → `rc=0`, `{"ok": true, ...}`
  - Round-1 SEC-2 required fail-closed verification when no trusted key is supplied, and trusted-key verification to prove origin. An attacker who replaces the release set with their own tarball/SBOM, recomputes artifact hashes and `SHA256SUMS`, and sets `signing.signed: false` gets exit 0 and `ok: true` from `--verify`, including when the caller passed the expected out-of-band `--public-key`. A verifier script that checks the exit code or `ok` (as the shipped tests do) accepts the forged release.
- Why it matters: the signature is optional in the verifier's decision. The release workflow always signs, but a consumer has no way to know that the artifact they downloaded was produced by it unless the verifier refuses unsigned manifests and enforces the trusted key. This bypasses the exact control round-1 SEC-2 added.
- Required fix:
  - Treat an unsigned manifest as a verification failure by default, and always when `--public-key` or `--key` is supplied (`--public-key` means "require authenticity"). Only an explicit opt-in flag (for example `--allow-unsigned`, distinct from `--allow-bundled-key`, or reuse `--allow-bundled-key` with a clear label) may verify an unsigned set for self-consistency, and it must report `trusted_key: false` and a warning.
  - When no key option is given and the manifest is signed, keep the fail-closed behavior; when no key option is given and the manifest is unsigned, fail closed unless the explicit opt-in is present.
  - Update `docs/RELEASE.md` to say unsigned sets fail `--verify` by default and how the opt-in self-consistency mode behaves.
  - Add tests: (a) unsigned manifest with matching `SHA256SUMS` fails `--verify` with no key; (b) unsigned manifest fails `--verify --public-key K`; (c) unsigned manifest fails `--verify --key K`; (d) unsigned manifest passes only with the explicit opt-in and reports `trusted_key: false` plus a warning.
- Acceptance check: the four new tests pass; a forged unsigned replacement set cannot return exit 0 or `ok: true` from `--verify` without the explicit opt-in.

### SEC2-2 (Medium) — Stale worker can still write run output artifacts after lease loss

- Files: `aegis/runner.py:1138-1175` (`_finalize`), `aegis/runner.py:1217-1218` (only lease check in the objective loop), `aegis/worker.py:355-364` (lease check only after `dispatch`), `aegis/worker.py:464-465` (same `out_dir` on retry).
- Evidence:
  - `run_once` checks the lease before `dispatch` and after it returns; `_perform` checks before each broker action; and the objective loop checks once per role.
  - `_finalize` writes `run-manifest.json`, `findings.json`, `findings.sarif`, `report.md` and copies `evidence-bundle/` files through `_write_outputs` before its `store.put("runs", ...)` call, and it has no `lease_check` call. If the lease is lost after the last agent role's final action (for example during report generation or while a reclaimed attempt starts), the stale attempt still writes all run outputs to disk; only the later fenced database write fails with `StaleFenceError`.
  - On a retried job the payload keeps the same `run_id` and `out_dir` (`worker.py:464-465`), so the stale attempt and the new owner can write to the same directory. A stale attempt can overwrite the new attempt's `run-manifest.json`/report files, or leave a fresh-looking report for a run it no longer owns.
- Why it matters: V2-03 requires a stale worker not to update run state after lease loss. Fencing the database does not stop filesystem run state, and reports/manifests are the operator-facing artifact.
- Required fix:
  - Call `lease_check()` at the start of `_finalize` and before writing report/manifest/evidence-bundle outputs (or pass it into `_write_outputs` and check before each write); raise `WorkerError("STALE_FENCE_TOKEN")` (or propagate the lease check failure) before creating or replacing any output file.
  - Make the stale attempt fail before writing files when its lease was lost at that point. Prefer writing outputs to a temporary path and atomically replacing only after the fenced run-state write succeeds, or at minimum check the lease immediately before writing outputs.
  - Add a test with `run_scan(..., lease_check=...)` where the callback raises after the final objective action and before `_finalize`, asserting `STALE_FENCE_TOKEN` and that no new/overwritten `run-manifest.json`/`report.md` is written.
- Acceptance check: a stale attempt cannot create or overwrite run outputs after its lease is lost; the test proves the files are absent/unchanged.

### SEC2-3 (Medium) — Key rotation updates evidence-store files/meta but breaks persisted artifact records for legacy evidence

- Files: `aegis/evidence.py:290-316` (`_read_by_sha` label check), `:330-346` (`_verify_meta`), `:368-410` (`rekey`), `aegis/cli.py:779-807` (`_cmd_evidence_rekey`), `README.md:193,249`, `docs/THREAT_MODEL.md` row 19.
- Evidence:
  - `rekey()` rewrites the raw/redacted files and the `meta/<evidence_id>.json` copies under the evidence store, and returns updated artifacts, but it does not update artifact records persisted elsewhere (the `evidence` documents in `aegis.db` / PostgreSQL run store). `evidence rekey` exposes only `--dir`; it has no store option and does not persist the returned records.
  - `_read_by_sha` and `_verify_meta` fail closed on an encryption-label mismatch. For v1.0 data encrypted as `AEGIS1` (record label `chacha20-poly1305`), rekey writes `AEGIS2` (`chacha20-poly1305:v2:pure`) and updates meta. The old persisted artifact record still says `chacha20-poly1305`, so any run record using it now fails verification/read.
  - Reproduced with a legacy `AEGIS1` artifact (raw + redacted encrypted with `algorithm="chacha20-poly1305"`, meta/record label `chacha20-poly1305`):
    - before rekey, `EvidenceStore(root, cipher_key=old).verify(old_record)` → `True`.
    - after `rekey([art], new_c)`, `updated[0].encryption` → `chacha20-poly1305:v2:pure`, new record verifies `True`.
    - persisted old record with new key + previous key: `verify(old_record)` → `False`; `get_raw(old_record)` raises `EvidenceIntegrityError: ENCRYPTION_LABEL_MISMATCH`.
  - README and the threat model say key rotation is supported with CLI `evidence rekey` / `--previous-key` and only note that rotation is "per-artifact, not transactional"; they do not state that existing run-store artifact records become unreadable/unverifiable until rewritten.
- Why it matters: an operator following the documented rotation procedure loses access to prior runs' evidence until every stored artifact record is rewritten by hand. The failure is fail-closed (good), but the documented rotation path is incomplete and contradicts the claim that rotation is supported. Reports, retests, and bundle export that use stored artifact records will fail after rotation.
- Required fix (choose one and document it):
  - Preferred: let `evidence rekey` (and a library helper) update persisted artifact records in the run store, for example `evidence rekey --dir DIR --store DB` (or `--store-dsn`) that rewrites `evidence` documents by `evidence_id` after tenant/engagement validation; and/or
  - If store updates are out of scope, state explicitly in README, `evidence rekey --help`, and the threat model that rotation updates evidence-store files/meta only and that stored run artifact records must be rewritten to the new label, and report the updated records/paths so callers can persist them; add a check/command that detects stale stored records.
  - Add a test that starts with a legacy `AEGIS1` artifact record persisted in a store, runs the documented rotation (including the chosen store-update path), and verifies that a run/style artifact read through the store succeeds with the new key (or fails closed with a clear documented error if only evidence-store rotation is claimed).
- Acceptance check: after the documented rotation, persisted legacy artifact records verify and `get_raw` works with the new key (or the documentation/CLI explicitly limits the claim and the error is actionable).

## 4. Low notes (optional; not blocking)

- **L-1 — Durable outbox failure stalls the relay; no shipped caller registers a durable consumer.** In `EventBus.pump` (`aegis/outbox.py:210-224`), a durable consumer failure or exhausted `FAILED` receipt sets `delivery_failed` and `break`s the loop, so one poisoned event stops delivery of all later events until an operator calls `retry()`. Also, the only shipped `EventBus` caller (`scripts/pg_smoke.py:79-80`) uses plain `subscribe()`, not `subscribe_durable()`, so the new receipt path is exercised only by tests; document this and consider bounded skip/dead-letter behavior or explicitly record head-of-line blocking as a residual risk.
- **L-2 — Malformed bundled key crashes `--verify` instead of returning JSON failure.** `scripts/build_release.py:546-549`: `pub = bytes.fromhex(key_doc["public_key"])` is not inside the surrounding `try`; invalid hex/odd-length values raise a traceback (exit non-zero, so fail closed) rather than `{"ok": false, ...}`. Wrap it with the other key-parsing errors.
- **L-3 — Seccomp profile is still not adversarially profiled.** Table coverage and a normal command with `seccomp=True` pass; blocked-syscall behavior, `clone` flag filtering and aarch64 numbers are not individually exercised here. Keep the unverified label in the threat model.

## 5. What was NOT verified

- **Live PostgreSQL 16 + pgvector.** No server and no `psycopg` in this VM; `migrations/0002_job_fence.sql`, `fenced_job` checks, side-effect ledger and outbox receipt SQL were not executed. `tests.test_job_fence` PG classes skip here; the CI `postgres` job runs `tests.test_job_fence`.
- **Native `cryptography` backend.** Package absent; parity tests skip here; CI installs a pinned wheel.
- **Rootless podman / gVisor.** Binaries absent; only builders and fail-closed paths tested.
- **Seccomp blocked-syscall behavior / adversarial escape testing.** Not performed.
- **Docker builds, Compose smoke, kind/Kubernetes, Playwright browser E2E, GitHub Actions workflows.** Not run here (no Docker/kind/browser/node_modules); checked statically and through Python tests only. The release signing secret and attestation were not run in Actions.
- **Live GitHub draft PR creation/retry, live OpenAI/Anthropic/Neo4j checks.** Not run; forge idempotency is tested against the loopback fake and local git only.
- **Console typecheck/test/build.** Not run (`console/node_modules` absent).
- **Evidence rotation against a real run store (SQLite/PostgreSQL).** Reproduced with a legacy `AEGIS1` artifact and the library API; a full end-to-end CLI rotation against a persisted `aegis.db` run was not run (the finding is from code paths and the library reproduction).

## 6. Verdict

**CHANGES REQUIRED**

Fix SEC2-1 (High) and SEC2-2, SEC2-3 (Medium) before Wave 2 re-review. Round-1 findings SEC-1, SEC-3..SEC-10 are fixed as verified above; SEC-2 is incomplete because of SEC2-1. L-1..L-3 are optional notes / documented residuals.
