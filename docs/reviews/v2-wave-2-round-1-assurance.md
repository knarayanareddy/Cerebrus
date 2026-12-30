# Wave 2 round 1 — Correctness & Assurance review

Reviewer: fresh Correctness & Assurance Critic (did not implement Wave 2).
Date: 2026-12-30. Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06
(`git status --short`, `git diff`, new files under `migrations/`, `scripts/`,
`tests/e2e/`, `deploy/k8s/overlays/`, `.github/workflows/`).

Commands run:

- `python3 -m unittest discover -s tests -t .` → `Ran 849 tests in 142.831s`, `OK (skipped=11)`, exit 0.
- `(cd controlplane && GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test -count=1 ./...)` → all packages `ok`.
- Targeted probes for scope method handling (see A-03).

## Ratings

| Area | Rating | One-line reason |
|---|---|---|
| V2-03 job fencing, side-effect ledger, outbox idempotency | 5/10 | Logic reads sound, but no executed test hits the PostgreSQL fence/side-effect/receipt SQL and a lease-lost worker keeps acting. |
| V2-04 crypto, evidence, scope, sandbox | 6/10 | Labels and rotation are careful; method scope is not passed from tools to egress, and native crypto never runs. |
| V2-06 release, CI, E2E | 6/10 | Scripts and workflows are well structured and honestly labelled unverified, but dirty-tree refusal misses untracked files and reproducibility wording is broader than the code. |
| Test quality and fake-vs-live honesty | 5/10 | Good local tests, but core PG behaviour is asserted with fakes/`inspect.getsource`, and native crypto is skipped everywhere. |
| Documentation consistency | 5/10 | `docs/THREAT_MODEL.md` and `README.md` still state "no fencing token" and "no seccomp"; README test count is stale. |

## Findings

### A-01 — High — PostgreSQL fencing, side-effect and outbox-receipt SQL has no executed test; CI Postgres job does not cover it

- File: `tests/test_job_fence.py:44`, `tests/test_job_fence.py:186-225`, `.github/workflows/ci.yml:62-63`, `migrations/0002_job_fence.sql`, `aegis/pgstore.py:285-331, 836-1000`.
- Evidence: `tests/test_job_fence.py` never uses `PostgresStore` against a live server. It uses `FencedQueueStore` (an in-memory SQLite subclass) and, for the store API, `inspect.getsource` string checks (`claim_src`, `reclaim_src`) plus `inspect.signature`. The CI `postgres` job runs only `tests.test_pgstore tests.test_outbox tests.test_memory`; local runs skip all PostgreSQL classes (`skipped=11`). No test asserts `fenced_job` rejects stale writes, that `StaleFenceError` prevents a document/event/approval write, that `begin_side_effect`/`complete_side_effect`/`fail_side_effect` and `claim_outbox_receipt`/`finish_outbox_receipt` behave correctly under real SQL, or that an existing 0001 database upgrades to 0002.
- Why it matters: V2-03 is a P0 trust control. The acceptance checks ("a stale worker cannot update job, finding, approval, remediation, or run state after lease loss"; "outbox duplicate delivery is idempotent") are currently evidenced only by fakes and source-string matching. SQL errors, `FOR SHARE` ordering, transaction rollback and migration upgrade defects would not be caught here or in the CI job as configured.
- Required fix: add PostgreSQL integration tests (skipped cleanly when `pg_support.pg_dsn()` is `None`) that exercise: claim/reclaim/retry token bumps; stale `finish_job`/`renew_job_lease` rejection; stale writes through `fenced_job` for `put`, `append_event`, `record_decision`, `consume_approval`, side effects and receipts; side-effect replay and key-reuse failures; outbox duplicate delivery; upgrade from a 0001-only schema. Add the new test module to the `postgres` CI job's test list.
- Acceptance check: CI `postgres` job runs the new tests against PostgreSQL 16 + pgvector and they pass; local system-python run still skips them cleanly.

### A-02 — Medium — A worker that loses its lease keeps running target actions; fencing only blocks database writes

- File: `aegis/worker.py:248-274`, `aegis/worker.py:309-350`, `aegis/worker.py:430-447`.
- Evidence: the heartbeat thread returns silently when `renew_job_lease(..., fence_token=...)` returns `False` (`aegis/worker.py:272-273`). Nothing signals the job thread. `run_once` only detects lease loss when a store write raises `StaleFenceError`. `_handle_run` catches every exception around the payload write (`except Exception: pass`, line 444) and then calls `scan_fn`. During a scan, HTTP/active-probe requests are made outside any store write check; if a job was reclaimed and a second worker started it, both workers can send requests to the target while only one can persist findings.
- Why it matters: duplicate target interaction is a side effect (and may consume single-use approvals or produce conflicting response state). V2-03 asks for duplicate side effects to be prevented, not only duplicate database rows.
- Required fix: create a shared lost-lease `threading.Event` in `_start_heartbeat`; set it when `renew` returns `False`; check it before `scan_fn`, before each broker action (or via a context callback passed into the run loop), and raise `WorkerError("STALE_FENCE_TOKEN")`; do not swallow `StaleFenceError` in `_handle_run`. Add a test where renew returns `False` mid-run and assert the scan/action stops with `STALE_FENCE_TOKEN`.
- Acceptance check: unit test proves no further tool/scan calls occur after lease loss; a stale attempt cannot send target requests after reclaim.

### A-03 — Medium — Method scope is not passed from tool handlers to the egress guard; allowed HEAD requests are denied and connection-time method is assumed to be GET

- File: `aegis/tools.py:730,764`, `aegis/tools_active.py:168,201,289,349`, `aegis/runner.py:940`, `aegis/egress.py:55-64,145-151`, `aegis/scope.py:535-575`.
- Evidence: `aegis/scope.py` checks method with `ScopeMatcher.check_url(url, method=...)`; `aegis/policy.py` passes the method for URL tools. But every tool handler calls `context.egress.check_url(url)` / `check_redirect(from, to)` without the method, and `EgressGuard.check_url` defaults `method=None` to `GET`. Probe with a RoE that includes `lab.test` and `method:HEAD`:
  - `ScopeMatcher(["lab.test", "method:HEAD"], []).check_url("http://lab.test/", method="HEAD")` → allowed;
  - `...check_url("http://lab.test/", method="GET")` → `METHOD_NOT_ALLOWED`;
  - `http.observe` with `method="HEAD"` therefore passes policy but fails its egress check.
- Why it matters: the new method allowlist is not enforced against the actual outbound method at connection time; it denies an allowed non-GET tool request and gives false assurance that the guard knows the method used.
- Required fix: pass the actual method from `_http_observe`, the redirect follow, active probe, browser and proof handlers into `check_url`/`check_redirect` (and `runner.py` preflight, where the method is known or set to the tool's method), so policy and egress check the same value. Add handler-level tests for GET/HEAD with `method:GET`, `method:HEAD` and empty allowlists, including redirects.
- Acceptance check: HEAD succeeds through `http.observe` under `method:HEAD`; GET is denied; `method:` exclusions apply at the connection-time egress check as well as in policy.

### A-04 — Medium — `DurableOutboxConsumer` is unused in production and has no recovery path for STARTED/FAILED receipts

- File: `aegis/outbox.py:357-445`; call sites: `grep -rn "DurableOutboxConsumer" aegis/ controlplane/ scripts/` returns only `aegis/outbox.py` and tests.
- Evidence: `OutboxRelay`/`EventBus` still deliver to subscribers that use the in-memory `DeduplicatingConsumer`; no production code constructs `DurableOutboxConsumer`. The class itself leaves a `STARTED` receipt forever if the handler crashes after claim (duplicate delivery returns `duplicate: True, status: "STARTED"` without running the handler), and records `FAILED` and re-raises on handler error, but there is no function to clear/retry a FAILED or STARTED receipt despite the docstring saying "until an operator clears the receipt".
- Why it matters: the acceptance check "outbox duplicate delivery is idempotent" is satisfied only as an unused helper; on a crash, an event can be skipped permanently (silent loss) and a failed event cannot be retried.
- Required fix: either wire the durable receipt consumer into the relay/bus/worker consumer path, or provide an explicit consumer registration helper that production uses; add a recovery method (with attempt limit) for STARTED/FAILED receipts, and tests for the crash-between-claim-and-handler window and operator retry.
- Acceptance check: production path uses the receipt; simulated crash after claim can be recovered and the handler runs exactly once after recovery; duplicate delivery after DONE never reruns.

### A-05 — Medium — Release builder refuses only tracked dirty changes but packages untracked files with the HEAD commit in the manifest

- File: `scripts/build_release.py:92-107, 303-314`.
- Evidence: `dirty = bool(_git(root, "status", "--porcelain", "--untracked-files=no"))` checks only tracked files. `collect_files` runs `git ls-files -z --cached --others --exclude-standard` and includes untracked non-ignored files in the tarball and SBOM. A local run with an untracked source file (or a future script not yet added) records `commit = HEAD` and `dirty: false` while shipping bytes not in that commit. The test suite only builds with `--allow-dirty` on the current workspace and does not assert refusal for untracked files.
- Why it matters: release provenance and the clean-install reproduction claim are wrong when untracked files leak into the artifact; SBOM file hashes and the manifest commit disagree with the Git tree.
- Required fix: include untracked (non-ignored) files in the dirty check and refuse them unless `--allow-dirty`; or build the archive strictly from `git archive HEAD`. Add a test with an untracked file to prove refusal.
- Acceptance check: untracked non-ignored files cause exit 2 without `--allow-dirty`; with `--allow-dirty` the manifest records a dirty/untracked flag.

### A-06 — Medium — Native crypto backend is never executed here or in CI

- File: `tests/test_crypto_native.py:226,246`, `.github/workflows/ci.yml:20-44`.
- Evidence: `cryptography` is not installed in this environment, so the two native parity tests are skipped (`OK (skipped=11)` includes both). The CI `python` job only sets up Python 3.12 and runs the suite; it never installs `cryptography`, so those tests skip in CI too.
- Why it matters: V2-04 acceptance says "Native and pure-Python implementations pass the same RFC vectors". A backend that is implemented but never executed is unverified; an import/API mismatch in the lazy native path would ship undetected.
- Required fix: add a CI step or job that installs a pinned `cryptography` version and runs `tests.test_crypto_native` (and the crypto/evidence tests) with the native backend available; keep the pure-Python default when the package is absent.
- Acceptance check: CI log shows the native tests executed and passed (not skipped).

### A-07 — Medium — Docs still state the old limitations (no fencing token, no seccomp, stale test count)

- File: `docs/THREAT_MODEL.md:64`, `docs/THREAT_MODEL.md:123`, `README.md:25`, `README.md:236`, `README.md:241`.
- Evidence: `docs/THREAT_MODEL.md:64` says "A late-finishing worker can overwrite a reclaimed attempt (no fencing token); documented" and `:123` says "Job fencing tokens, exactly-once side effects | Documented limitation". `README.md:241` repeats "Job leases/reclaim/retry exist but have no fencing token: a late-finishing worker can overwrite a reclaimed attempt." `README.md:236` says the sandbox "has no seccomp". `README.md:25` says "750 Python tests OK (9 skipped)" while the suite now runs 849 tests with 11 skipped.
- Why it matters: the assurance record and user-facing claims contradict the Wave 2 implementation. Readers cannot tell which protections are now present, and skipped counts are wrong.
- Required fix: update the threat-model rows and residual table to describe the implemented fence tokens, side-effect/outbox receipts, optional seccomp/rootless runner, and remaining limitations honestly; update README test count/status and the seccomp sentence (opt-in only, not default).
- Acceptance check: `grep` for "no fencing token" and "has no seccomp" returns no stale claim; README test count matches the full-suite run.

### A-08 — Low — Store API tests rely on source-string and signature checks instead of behaviour

- File: `tests/test_job_fence.py:186-225`.
- Evidence: `test_store_api_has_fence_columns_and_methods` asserts substrings in `inspect.getsource(PostgresStore.claim_job)` and counts occurrences in `reclaim_expired_jobs`, plus `callable(getattr(...))`. These pass even if SQL semantics are wrong; the new migration SQL is checked by string presence only.
- Why it matters: brittle tests give false confidence and break on harmless refactors.
- Required fix: keep a minimal API smoke check but move real assertions to executed PostgreSQL tests (A-01).
- Acceptance check: no core fencing behaviour depends on `inspect.getsource` assertions.

### A-09 — Low — Evidence key rotation and previous keys are not reachable from the CLI

- File: `aegis/cli.py` (evidence read path uses a single cipher key); `aegis/evidence.py:150-165,368-411`.
- Evidence: V2-04 added `previous_cipher_keys` and `rekey()` on `EvidenceStore`, and `verify_bundle` accepts previous keys, but the CLI decrypt/verify path still passes one key and has no rotation command or previous-key option. The implementing expert noted this.
- Why it matters: operators cannot run the documented rotation procedure through the supported CLI, so rotation is library-only.
- Required fix: add a CLI option for previous cipher keys on evidence read/verify and a rekey command or a documented script; or state clearly in docs that rotation is library-only and verify CLI evidence reads with previous keys.
- Acceptance check: CLI test verifies evidence encrypted with an old key after rotation.

### A-10 — Low — Release directory reproducibility claim is broader than the code (timestamps in SBOM and manifest)

- File: `scripts/build_release.py:1-17, 255-300, 336-342`.
- Evidence: the tarball is deterministic (fixed mtime/uid/gid/sorted entries), but `sbom.cdx.json` embeds `datetime.now(timezone.utc)` and `manifest.json` embeds `created_at` and the SBOM hash, so two runs on the same commit produce different SBOM/manifest bytes. The module docstring says "reproducible AEGIS release directory".
- Why it matters: users may expect byte-identical release directories; only the tarball is deterministic.
- Required fix: either state "deterministic source tarball; SBOM/manifest include build timestamps" or derive timestamps from `SOURCE_DATE_EPOCH`/commit time. Add a test if full reproducibility is intended.
- Acceptance check: documentation matches tested behaviour, or two builds produce identical files with a fixed `SOURCE_DATE_EPOCH`.

## Not verified in this environment

- Live PostgreSQL 16 + pgvector: migrations 0001/0002 execution, fencing SQL, side-effect and outbox-receipt SQL. No server and no `psycopg`; all PG test classes skipped.
- Native `cryptography` backend (package absent); native parity tests skipped.
- Rootless podman and gVisor (`runsc`) runner; seccomp blocked-syscall behaviour was not adversarially profiled (only the implementer's profile-install/exec test).
- Live egress/proxy/network/DNS behaviour; DNS and proxy-bind checks were tested with loopback fakes only.
- Docker image builds, Compose smoke, kind/Kubernetes deployment, GitHub Actions workflows (static checks only; no YAML parser/actionlint), Playwright browser E2E (no browsers/`node_modules`; specs and fake control plane are static-only here), live OpenAI/Anthropic/GitHub/Neo4j checks.
- Console typecheck/test/build (`console/node_modules` absent in this VM).
- Release build with a clean tree: the existing tests build with `--allow-dirty`; untracked-file refusal (A-05) is unproven by execution.

## Verdict

CHANGES REQUIRED
