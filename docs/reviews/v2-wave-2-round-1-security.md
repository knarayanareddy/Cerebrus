# Wave 2 — Round 1 — Security Architecture Critic

Date: 2026-12-30. Reviewer: fresh Security Architecture Critic (did not implement Wave 2).
Scope: uncommitted Wave 2 work for V2-03 (job fencing / side-effect idempotency),
V2-04 (crypto / evidence / sandbox / port scope), V2-06 (deployment / release).

Commands run:
- `git status --short`, `git diff`, inspection of all new/modified files in scope.
- `python3 -m unittest discover -s tests -t .` → exit 0 (environment-dependent tests skip).
- `tests.test_crypto_native tests.test_scope_ports tests.test_sandbox tests.test_job_fence tests.test_release_artifacts` → 108 tests, OK (skipped=2).
- Go tests under `controlplane/` with a clean Go 1.23.4 toolchain (`/tmp/go-toolchain`) → all packages pass.
- Targeted reproduction for SEC-3 (policy vs egress method scope).
- `git check-ref-format --allow-onelevel 'v1.0.0$(id)'` → accepted (exit 0).

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Trust boundaries and policy bypass | 7/10 | Port/protocol/method scope in `scope.py`/`policy.py` is mostly fail closed, but the connection-time egress check drops the HTTP method for `http.observe`. |
| Crypto and key handling | 8/10 | Versioned labels, lazy native backend and fail-closed unknown labels are sound; external release verification has a circular trust anchor. |
| Sandbox isolation | 7/10 | Opt-in seccomp and rootless/gVisor paths fail closed; the seccomp syscall list is incomplete and rootless/gVisor is unexecuted here. |
| Job fencing and idempotency | 7/10 | Fence design is atomic and fail closed on paper; real PostgreSQL paths could not be executed here, and worker TypeError fallbacks can drop the token. |
| Supply chain and release | 4/10 | Release workflow has raw tag/input shell interpolation, and the release packager can include untracked local secret files. |
| Threat-model and security docs | 5/10 | `docs/THREAT_MODEL.md` still states there is no fencing token, still lists fencing/key rotation as future work, and has a misplaced section. |
| Auth, RBAC and tenancy | 8/10 | No weakening of control-plane auth/RBAC; new job/receipt tables are additive and follow existing patterns. |

## 2. Findings

### SEC-1 (High) — Release workflow: shell injection from tag name and `workflow_dispatch` input

- File: `.github/workflows/release.yml:42-53` (also `:44-47`).
- Evidence:
  - The `Resolve version` step interpolates `${{ github.ref_name }}` and `${{ inputs.version }}` directly into a bash `run` block: `version="${{ github.ref_name }}"` / `version="${{ inputs.version }}"`.
  - `git check-ref-format --allow-onelevel 'v1.0.0$(id)'` exits 0, so a tag named `v1.0.0$(id)` is valid; `$(...)` inside the double-quoted assignment is expanded by bash before the version regex on line 49 runs.
  - `workflow_dispatch` `version` is free text and can contain `$(...)`, backticks or `"`; it is substituted the same way.
- Why it matters: a repository writer (who can push a tag or dispatch the workflow) can run arbitrary shell in a job that later has `contents: write`, `id-token: write`, `attestations: write`, and receives the release signing key in `$RUNNER_TEMP/release.key` in a later step. The injected step can modify `scripts/build_release.py`, alter `$GITHUB_ENV`, or leave a background process that reads the signing key once it is written. This is a path from repo write access to signing-key compromise and forged releases.
- Required fix: pass `github.ref_name`, `github.ref_type` and `inputs.version` through step `env:` variables and use only quoted shell variables (`"$REF_NAME"`, `"$VERSION_INPUT"`); validate before writing to `GITHUB_ENV`. Do not interpolate `${{ ... }}` expressions inside any `run:` block. Add a static test in `tests/test_release_artifacts.py` that fails if `${{ inputs.` or `${{ github.ref_name }}` or `${{ github.ref_type }}` appears in a `run:` block of any workflow.
- Acceptance check: the new pattern test passes; a dispatch input `$(touch /tmp/injected)` and a tag name `v1.0.0$(id)` both exit with "Invalid release version" and execute no shell command.

### SEC-2 (Medium) — Release verification trusts a public key shipped inside the same untrusted directory

- File: `scripts/build_release.py:431-450`; docs: `docs/RELEASE.md:44-52`.
- Evidence: `cmd_verify` checks the signature against `release-key.json` inside the directory being verified when `--key` is not supplied. `--key` is loaded with `load_signing_key()` (`scripts/build_release.py:424-427`), which requires a JSON file with a `private_key` field (`aegis/crypto.py:883-917`); a verifier who has only the public key cannot pass `--key`.
- Why it matters: an attacker who replaces the whole release set (`manifest.json`, `manifest.sig`, `SHA256SUMS`, `release-key.json`, tarball) with their own consistently signed set gets `{"ok": true}` from `--verify`. The signature check then proves only internal consistency, not authenticity. The release workflow's own CI check is fine because it uses the key file in `$RUNNER_TEMP`, but the documented offline verification path is circular for third parties.
- Required fix: add an explicit trusted-key input (`--public-key PATH_OR_HEX` accepting the published Ed25519 public key / `key_id`) and require either `--public-key` or `--key` (private key, CI only) to validate a signed manifest. If only the bundled `release-key.json` is available, fail closed unless the caller passes an explicit `--allow-bundled-key` flag. Update `docs/RELEASE.md` to say the public key must come from an out-of-band source (release notes, repository) and that `release-key.json` is not a trust anchor. Add a test that swaps the key, signature and artifacts for an attacker-generated set and requires verification to fail.
- Acceptance check: a self-signed replacement set fails `--verify` without the trusted public key; the same set passes only with the expected out-of-band key.

### SEC-3 (Medium) — Connection-time egress check ignores the HTTP method for `http.observe`

- Files: `aegis/tools.py:730` (`context.egress.check_url(url)`), `aegis/tools.py:764` (`context.egress.check_redirect(current_url, location)`).
- Evidence (reproduced):
  - `ScopeMatcher`/policy with include `["http://127.0.0.1:8080", "method:HEAD"]` and a HEAD action → policy `ALLOW ['R1_ALLOWED']`.
  - The same guard with `guard.check_url("http://127.0.0.1:8080/")` (no method, as `_http_observe` calls it) → `allowed=False, reason_code=METHOD_NOT_ALLOWED` (defaults to GET).
  - `guard.check_url("http://127.0.0.1:8080/", method="HEAD")` → allowed.
  - With include `method:GET` and a HEAD action, policy correctly denies `METHOD_NOT_ALLOWED`.
- Why it matters: `http.observe` is the only tool that can send a non-GET method, and its connection-time check always evaluates the GET policy instead of the actual method. Policy still blocks a HEAD request under a GET-only allowlist, so this is not a full broker bypass today, but it violates the V2-04 requirement to enforce method scope in `egress.py` as well as `policy.py`. It also makes a HEAD-only signed RoE unusable (policy allows, egress refuses) and leaves any future caller that skips or mis-normalizes the policy method check under-enforced at the connection boundary.
- Required fix: pass `method=method` to both `context.egress.check_url(...)` and `context.egress.check_redirect(...)` in `_http_observe`. Add a tool-level test (loopback lab server or stub egress) showing HEAD is allowed under `method:HEAD`, denied under `method:GET`, and redirect checks use the same method.
- Acceptance check: `_http_observe` egress calls carry the effective method; the new test covers both allow and deny.

### SEC-4 (Medium) — Release tarball can include untracked local files, and key exclusion is suffix-only

- File: `scripts/build_release.py:77-107` (exclusions), `:91-106` (`collect_files`), `:307` (dirty check).
- Evidence: `collect_files` runs `git ls-files -z --cached --others --exclude-standard`; the clean-tree check is `git status --porcelain --untracked-files=no`, so untracked non-ignored files do not mark the release dirty. `_is_excluded` only rejects `*.key`, `*.publisher.pub`, `deploy/.env`, `deploy/secrets/`, `.env`, some caches and `.cloud-attachments/`. An untracked `operator-key.json`, `my-release-key.json` or `.env.production` in the repository root is packaged into the tarball and SBOM (with file hash) even though the script docstring and `docs/RELEASE.md` say the archive contains "no ... keys".
- Why it matters: an operator who builds a release from a working tree that contains an untracked key or environment file can publish the private key or secrets in the draft release. CI from a fresh checkout usually will not have such files, but the tool accepts the situation without warning and reports `dirty: false`.
- Required fix: package only tracked files at HEAD (`git ls-files --cached`, or `git archive`), and mark a release dirty / refuse it when untracked non-ignored files exist (or require an explicit `--allow-untracked` flag). If untracked files remain supported, replace suffix matching with a strict allowlist; a denylist of key names cannot be complete. Add a test that creates an untracked `operator-key.json` / `.env.production` and asserts it is excluded or the build is refused/dirty.
- Acceptance check: untracked secret-like files are never in the tarball; the manifest `dirty` flag is true when untracked files exist.

### SEC-5 (Medium) — Threat model contradicts V2-03/V2-04 and is structurally broken

- File: `docs/THREAT_MODEL.md:64`, `:88`, `:123`, `:126`.
- Evidence:
  - Row 16 residual risk still says: "A late-finishing worker can overwrite a reclaimed attempt (no fencing token); documented".
  - Section 5 residual table still lists "Job fencing tokens, exactly-once side effects | Documented limitation" and "Evidence key rotation, retention/deletion jobs ... | Phase 04/11", although V2-03 adds fencing/idempotency and V2-04 adds `rekey()`/`previous_cipher_keys`.
  - `## 3a. Scope entries: port, protocol and method` is inserted at line 88 inside section 4, splitting section 4's bullet list; the HMAC/verification bullets now appear under 3a.
- Why it matters: the threat model is the authoritative security document for trust boundaries and residual risk. As written it tells reviewers and operators that fencing and rotation do not exist, and contradicts the new code and `docs/ROADMAP_V2.md`.
- Required fix: update row 16 mitigation/residual to describe the fence token and fenced writes (and the remaining "tool execution continues until the next write/heartbeat" caveat if not already handled); remove or downgrade the two residual-table rows; move section 3a to its own top-level section after section 4 (or renumber sections consistently). Also record the PostgreSQL live-verification gap as a residual risk.
- Acceptance check: `grep -n "no fencing token" docs/THREAT_MODEL.md` returns nothing; section headings are `1,2,3,3a,4,5`; residual table matches the implemented state.

### SEC-6 (Low) — seccomp profile omits the new mount API and namespace-creating clone flags

- File: `aegis/sandbox.py:61-88`.
- Evidence: the x86_64 list blocks `mount` (165), `umount2` (166), `unshare` (272), `setns` (308), `mount_setattr` (442) but not `open_tree` (428), `move_mount` (429), `fsopen` (430), `fsconfig` (431), `fsmount` (432), `fspick` (433); `clone`/`clone3` with namespace flags are also not filtered. The module docstring claims the profile blocks mount/namespace changes.
- Why it matters: the profile is opt-in and runs inside user/mount/PID/net namespaces, so this is not a direct host escape. It is still an incomplete filter relative to its own description and to the V2-04 "adversarial review of syscall paths" goal; a process inside the sandbox can still create mounts through the new mount API.
- Required fix: add syscall numbers 428-433 (x86_64; on aarch64 verify the numbers for the target kernel) to the blocked list, or narrow the docstring/claim. Add a small table test that the documented mount/namespace syscalls are all present. Low priority; keep the "not adversarially profiled" label.
- Acceptance check: numbers present in both architecture tables and a normal sandbox command with `seccomp=True` still passes.

### SEC-7 (Low) — Worker fence fallback can drop the token on any `TypeError`

- File: `aegis/worker.py:258-261` and `:363-369`.
- Evidence: when `renew_job_lease(..., fence_token=...)` or `finish_job(..., fence_token=...)` raises `TypeError`, the worker retries the unfenced call. The `except TypeError` was meant for legacy stores that do not accept the keyword, but it also catches a `TypeError` raised inside a fence-aware implementation, after which the stale attempt could renew or finish without the token check.
- Why it matters: this is a fail-open pattern in the trusted worker path. With the current `PostgresStore` the fenced calls do not normally raise `TypeError`, so exploitability is low, but the code should not silently fall back to a weaker call.
- Required fix: decide support once via `inspect.signature` before calling (as the codebase already does elsewhere), or catch only the specific "unexpected keyword argument" case by checking the signature. Do not re-issue an unfenced call after an arbitrary `TypeError`.
- Acceptance check: a store whose `finish_job` raises `TypeError("boom")` does not get an unfenced retry; a legacy store without the keyword still works.

### SEC-8 (Low) — Durable outbox receipts have no implemented recovery for `FAILED`/`STARTED`

- Files: `aegis/outbox.py:398-427`, `aegis/pgstore.py:839-893`.
- Evidence: `DurableOutboxConsumer.process` records `FAILED` in PostgreSQL (or the document store) when the handler raises and re-raises, and on every duplicate returns `duplicate: true` without running the handler. `STARTED` receipts left by a crashed consumer are also never reclaimed. The docstring says "until an operator clears the receipt", but no method or API to clear/retry a receipt exists anywhere in the diff. With PostgreSQL the only recovery is manual SQL; the relay will keep redelivering an event whose handler never runs again.
- Why it matters: duplicate delivery is idempotent (good), but a transient handler failure or worker crash poisons the consumer for that `event_id`, creating a silent event-loss path for downstream state. This is primarily an assurance/liveness issue; I note it here because the `STARTED`/`FAILED` receipt states are the security-relevant recovery contract.
- Required fix: add a bounded retry/clear API (for example `retry_receipt(consumer, event_id)` for `FAILED`, and a claim lease/expiry for `STARTED` or an explicit operator reset command), with tests for transient failure then success and for stale `STARTED` reclaim. Low priority for this wave; acceptable only if explicitly documented as manual-SQL-only and tracked as an open residual risk.
- Acceptance check: a failed handler can be retried once without raw SQL; duplicate success still does not re-run the handler.

### SEC-9 (Low) — Pure default AEAD still writes the legacy label, and `rekey()` keeps it

- Files: `aegis/crypto.py:593-640`, `aegis/evidence.py:368-406`.
- Evidence: `aead_encrypt` with `backend="auto"` and the pure-Python path still returns the `AEGIS1` legacy header with implicit label `chacha20-poly1305`; `AEGIS2` with `chacha20-poly1305:v2:pure` is written only when native is available or `algorithm=` is passed explicitly. `EvidenceStore.rekey()` calls `aead_encrypt(new_key, plaintext, aad=...)` without an explicit algorithm, so rotated artifacts also stay on the legacy label.
- Why it matters: this is not a cryptographic downgrade (same RFC 8439 primitive; legacy bundles must keep verifying), but the V2-04 "versioned algorithm labels" goal is only partial on hosts without `cryptography`, and rotated files do not gain the versioned header.
- Required fix (optional / low): have new encryptions (including `rekey`) write the `AEGIS2` pure label by default while still reading/verifying `AEGIS1`; keep the legacy emit path behind an explicit `algorithm=` only if compatibility requires it. Add a test that new pure evidence carries `AEGIS2` and old fixtures still decrypt.
- Acceptance check: new encrypted artifacts show `chacha20-poly1305:v2:pure`; legacy fixtures verify unchanged.

### SEC-10 (Low) — GitHub forge idempotency can return a closed draft PR; local cleanup can delete a preexisting branch

- Files: `aegis/forge.py:456-476` (existing PR lookup), `:474` / `:503-509` (branch reuse and best-effort delete).
- Evidence: `_find_existing_pr` queries `state=all` and accepts any matching PR with `draft: true`; a closed or superseded draft PR is returned as `replayed: True` success without checking `state`. On branch-create 422 the code reuses the existing branch; if a later step fails it calls `_delete_branch_best_effort(head)`, which deletes that branch even if this attempt did not create it. `head` is constrained to the `aegis/fix-<remediation_id>` namespace by the callers, so the blast radius is limited.
- Why it matters: a caller can be told a PR is "published" when the matching draft is closed, and a retry after a partial failure can delete a branch from an earlier attempt in the same namespace. Draft-only guarantees are not weakened (non-draft/merged PRs fail closed).
- Required fix (optional / low): include PR state in the lookup result and refuse/report `PR_CLOSED` instead of replaying, or explicitly return the state; only delete the branch if this call created it (remember whether the 422 branch reuse happened). Add loopback-fake tests for closed draft and reused-branch failure.
- Acceptance check: closed draft is not reported as a fresh published replay; a branch not created by the current call is not deleted.

## 3. What was NOT verified

- **PostgreSQL live behavior.** No PostgreSQL server and no `psycopg` in this VM. `migrations/0002_job_fence.sql`, the `FOR SHARE` fence checks, `fenced_job` error paths, side-effect ledger SQL and outbox receipt SQL were not executed against PostgreSQL. `tests.test_job_fence` uses an in-memory `FencedQueueStore` and source inspection for `PostgresStore`; `tests.test_pgstore`/`tests.test_outbox` skip here. The central V2-03 acceptance check ("stale worker cannot update state") therefore has no live-database evidence in this environment; it must run in the CI `postgres` job (and chaos scenarios remain future work in V2-15).
- **Native `cryptography` backend.** The package is absent; parity tests skip (2 skipped). Native Ed25519/ChaCha20-Poly1305 key generation, signing, AEAD and AEGIS2 native decrypt were not executed.
- **Rootless podman / gVisor.** `podman` and `runsc` are absent; only command builders and fail-closed paths were tested, not real container execution or loopback rejection at runtime.
- **Seccomp blocked-syscall behavior.** The test suite ran a command with `seccomp=True`, but no blocked syscall was individually probed and no adversarial escape/resource-exhaustion suite was run.
- **Docker builds, Compose smoke, kind/Kubernetes, Playwright E2E.** Not run here (no Docker/kind/Chromium/node_modules for `tests/e2e`). Workflow YAML and E2E specs were checked statically; the fake control-plane protocol was smoke-tested in Python only.
- **GitHub Actions workflows.** None ran here. Findings SEC-1/SEC-2 are from static analysis plus the local git ref-format and verification checks.
- **Live GitHub draft PR creation/retry, live OpenAI/Anthropic/Neo4j checks.** Not run; forge idempotency was tested against the loopback fake and local git only.
- **Release signing with a real repository secret.** Release build/verify was exercised locally with generated keys and the scripts' tests; `AEGIS_RELEASE_SIGNING_KEY` handling in GitHub Actions was not executed.

## 4. Verdict

**CHANGES REQUIRED**

Fix SEC-1 (High), SEC-2, SEC-3, SEC-4 and SEC-5 (Medium) before Wave 2 re-review. SEC-6..SEC-10 are low/optional notes; record them in the fix log and address or explicitly cap them.
