# Wave 2 round 2 — Correctness & Assurance review

Reviewer: fresh Correctness & Assurance Critic (did not implement or fix Wave 2).
Date: 2026-12-30. Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06 after the
round-1 fixes (`docs/reviews/v2-wave-2-round-1-fixes.md`). Checked every round-1
Assurance finding (A-01..A-10) and looked for new defects.

Commands / probes run:

- `python3 -m unittest discover -s tests -t .` → `Ran 870 tests in 248.525s`,
  `OK (skipped=12)`, exit 0.
- `python3 -m unittest tests.test_release_artifacts tests.test_deploy_manifests
  tests.test_job_fence tests.test_tools tests.test_crypto tests.test_crypto_native
  tests.test_evidence_encryption tests.test_cli_v2 tests.test_scope_ports
  tests.test_forge tests.test_outbox tests.test_worker` → `Ran 239 tests in
  112.782s`, `OK (skipped=5)`, exit 0.
- Go: `GOROOT=/tmp/go-toolchain/go PATH=/tmp/go-toolchain/go/bin:$PATH go test
  -count=1 ./...` in `controlplane/` → all packages `ok`, exit 0.
- Real-runner lease probe (two runs of `aegis.runner.run_scan` with a
  `lease_check` callback that raises): lease check raising before the first
  objective → `status FAILED exit 1`, 0 actions, objectives PENDING; raising on
  the second call (inside `agents._perform` before the first action) → 0 actions,
  `recon` IN_PROGRESS, no further broker calls. See A2-02 for the test gap.
- Greps for stale capability claims in current docs and runtime strings
  (`aegis/runner.py`, `aegis/report.py`, `docs/PRODUCT_CHARTER.md`,
  `docs/UPSTREAM_MAPPING.md`, `tests/test_e2e.py`).

## 1. Round-1 finding verification

| ID | Status | Evidence |
|---|---|---|
| A-01 (High) | Fixed for code/tests; CI execution not verified here | `tests/test_job_fence.py:1181-1438` adds `PgFenceTests` (claim/reclaim token bumps, stale finish/renew, fenced `put`/event/decision/approval/side-effect/receipt writes, side-effect replay/reuse, outbox duplicate/recovery, 0001→0002 upgrade + idempotent re-apply). `.github/workflows/ci.yml` postgres job runs `tests.test_job_fence`. Still skipped locally (no PostgreSQL/psycopg). |
| A-02 (Medium) | Implemented; regression test gap remains (A2-02) | `aegis/worker.py:257-296` lost-lease event; `aegis/worker.py:337-385,447-553`; `aegis/runner.py:733,1216-1218,1268`; `aegis/agents.py:58,151-152`. Probe confirms the real runner stops before broker actions. Existing test uses a fake scan function. |
| A-03 (Medium) | Fixed | `aegis/tools.py:730,764` pass `method`; `aegis/tools_active.py` and `aegis/runner.py:941` pass their methods; handler tests in `tests/test_tools.py:372-406` cover HEAD allowed under `method:HEAD`, denied under `method:GET`, reverse case, and redirect method. |
| A-04 (Medium) | Fixed in code/tests; no shipped service registers a durable consumer (A2-05 Low) | `aegis/outbox.py:125-235` `EventBus.subscribe_durable`/`pump`; `aegis/outbox.py:413-600` bounded retry, stale `STARTED` reclaim, `retry()`; `aegis/pgstore.py:845-990`; tests `tests/test_job_fence.py:777-1000,1323-1395`. |
| A-05 (Medium) | Fixed | `scripts/build_release.py:89-114` packages tracked files only; `cmd_build` refuses untracked non-ignored files unless `--allow-dirty`; `tests/test_release_artifacts.py:785-829` builds with untracked `operator-key.json`/`.env.production` and asserts refusal and exclusion. |
| A-06 (Medium) | Fixed in CI; local skip labeled | `ci.yml` python job installs pinned `cryptography==44.0.0` and runs `tests.test_crypto_native` plus crypto/evidence tests; local run still skips the 2 native tests. |
| A-07 (Medium) | Partially fixed (README + threat model clean; other current docs/runtime strings stale → A2-01) | `docs/THREAT_MODEL.md` row 16/residual/headings updated; README updated; `aegis/runner.py:92`, `aegis/report.py:578`, `docs/PRODUCT_CHARTER.md:65,67,116,141`, `docs/UPSTREAM_MAPPING.md:71-72,80,98` still state no port scope / no seccomp / no fencing token. |
| A-08 (Low) | Fixed | `tests/test_job_fence.py:196-225` no longer uses `inspect.getsource`; behaviour assertions moved to `PgFenceTests`. |
| A-09 (Low) | Fixed | `aegis/cli.py:164-189,750-823` adds `evidence verify --previous-key` and `evidence rekey`; end-to-end rotation test in `tests/test_cli_v2.py`. |
| A-10 (Low) | Fixed | `scripts/build_release.py:258-267` honors `SOURCE_DATE_EPOCH`; `docs/RELEASE.md` states tarball is deterministic and SBOM/manifest are pinned by `SOURCE_DATE_EPOCH`; test `tests/test_release_artifacts.py:831-853` builds twice and compares bytes. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| V2-03 job fencing, side-effect ledger, outbox idempotency | 8/10 | Core SQL, migrations, ledger, receipts and PG tests are now substantive; live PG execution and a regression test for the real runner/agent lease wiring remain open. |
| V2-04 crypto, evidence, scope, sandbox | 8/10 | `AEGIS2` default, legacy read, CLI rotation and method-aware egress are well tested; native crypto, rootless/gVisor and adversarial seccomp remain unverified here. |
| V2-06 release, CI, E2E | 8/10 | Injection, trust-anchor, untracked-file, SBOM and reproducibility fixes are tested; Docker/Kind/Playwright/Actions still unverified. |
| Test quality and fake-vs-live honesty | 7/10 | PG tests are real (skipped here) and no tests weakened, but one assertion still checks only `AEGIS1`, and the runner lease hook is untested. |
| Documentation consistency | 6/10 | README and threat model are accurate; charter, upstream matrix and generated manifest/report limitations still contradict V2-03/V2-04. |

## 3. Findings

### A2-01 — Medium — Runtime limitations and current docs still deny port scope, seccomp and fencing

- Files: `aegis/runner.py:92`, `aegis/report.py:578` (fallback limitations),
  `docs/PRODUCT_CHARTER.md:65,67,116,141`, `docs/UPSTREAM_MAPPING.md:71-72,80,98`,
  `tests/test_e2e.py:118-122`, `docs/ARCHITECTURE_MVP_ADDENDUM.md:222`.
- Evidence:
  - `grep -n "host scope only, no port scope" aegis/runner.py aegis/report.py tests/test_e2e.py`
    → `aegis/runner.py:92`, `aegis/report.py:578`, `tests/test_e2e.py:120`; the
    manifest and Markdown report generated by every run still print
    `host scope only, no port scope`.
  - `docs/PRODUCT_CHARTER.md:65` says "Port-level scope is not enforced", `:67`
    says the sandbox "has no seccomp", `:116` (G3) says "no seccomp/AppArmor",
    and `:141` says "Host scope only; no port scope."
  - `docs/UPSTREAM_MAPPING.md:71` lists `V2-04 (port scope)` as future, `:72`
    says "no seccomp/AppArmor/gVisor", `:80` says "no fencing token", `:98`
    lists "Port-level scope" as deferred.
  - `tests/test_e2e.py:120` asserts the stale limitation text, so fixing the
    runtime strings breaks that test unless it is updated too.
- Why it matters: A-07/P-01 required removing stale claims, and the honesty
  rule applies to generated artifacts as well as README. Every Wave 2 run
  manifest and report currently tells an operator that port scope and fencing
  do not exist, contradicting the code, README, threat model and roadmap.
- Required fix: update the runtime limitation strings in `aegis/runner.py` and
  `aegis/report.py` (for example "host/CIDR/repo scope; optional signed-RoE
  port/protocol/method entries"), and align `tests/test_e2e.py`; update
  `docs/PRODUCT_CHARTER.md` and `docs/UPSTREAM_MAPPING.md` to describe the
  implemented V2-03/V2-04 controls as opt-in/optional where they are, with the
  same caveats as README/threat model. Mark the v0.1 addendum line as
  superseded by v1.0/v2, or update it deliberately. Do not rewrite historical
  ADRs or `docs/reviews/**`.
- Acceptance check: `grep -rnE "no port scope|Port-level scope|has no seccomp|
  no seccomp/AppArmor|no fencing token" README.md AGENTS.md aegis/runner.py
  aegis/report.py docs/PRODUCT_CHARTER.md docs/UPSTREAM_MAPPING.md
  docs/THREAT_MODEL.md tests/test_e2e.py` returns no unqualified claim that
  contradicts V2-03/V2-04; full test suite passes.

### A2-02 — Medium — Real run_scan/agent lease-loss wiring has no regression test and run_scan converts STALE into FAILED

- Files: `aegis/runner.py:733,1216-1218,1268,1330-1355`, `aegis/agents.py:58,147-152`,
  `aegis/worker.py:535-554`, `tests/test_job_fence.py:329-360`.
- Evidence:
  - `grep -n "lease_check" tests/*.py` shows only the fake
    `scanning_scan(..., lease_check=None, **kwargs)` in
    `tests/test_job_fence.py:339-343`, which calls `lease_check()` itself. No
    test calls the real `run_scan` with a `lease_check`, and no test exercises
    `agents._perform` raising before `broker.execute`.
  - Probe: a real `run_scan(..., lease_check=...)` that raises on its second
    call stops before the first broker action (0 actions, `recon` remains
    `IN_PROGRESS`), but returns `RunResult(status="FAILED", exit_code=1,
    error="RuntimeError: STALE_FENCE_TOKEN")`, and attempts the infrastructure
    `store.put("runs", ...)` path. Only the worker's post-scan
    `self._check_lease()` at `aegis/worker.py:553` turns that into
    `WorkerError("STALE_FENCE_TOKEN")` / the stale outcome. A regression that
    removed the `_perform` check, moved it after `broker.execute`, or removed
    the worker post-check would pass all current tests.
- Why it matters: A-02 is a trust control closing duplicate target interaction
  after lease loss. The existing test proves the hook is passed to a stub, not
  that the shipped scan loop uses it. The swallowed `WorkerError` also means a
  non-worker caller of `run_scan(..., lease_check=...)` receives a generic
  FAILED result and a spurious run-failure record attempt.
- Required fix: add a regression test that drives the real `run_scan` (or a
  real `AgentContext` + `agents._perform`) with a `lease_check` that starts
  passing and then starts raising: assert no `broker.execute` / tool call
  happens after the flip (e.g. find the lease flip before the first action and
  assert 0 actions recorded, and a second case that flips after action 1 and
  asserts no action 2), and assert the worker outcome is
  `STALE_FENCE_TOKEN` with no `job.completed`/`job.failed` event. Prefer having
  `run_scan` re-raise a `STALE_FENCE_TOKEN` error (check `getattr(exc, "code",
  None)`) instead of converting it into the generic FAILED path, or assert the
  post-check is the single conversion point.
- Acceptance check: the new test fails if the `lease_check()` call in
  `agents._perform` or the per-role check in `run_scan` is removed, and passes
  with no target/tool action after the lease flips.

### A2-03 — Low — Plaintext-evidence assertion still checks only `AEGIS1`

- File: `tests/test_worker.py:545-546`.
- Evidence: after the `AEGIS2` default change, the encrypted branch was updated
  to accept both headers (`:509`), but the unencrypted branch still asserts
  `not path.read_bytes().startswith(b"AEGIS1")`. An `AEGIS2` ciphertext leaked
  into the plaintext run would pass this assertion (the artifact-level
  `assertFalse(artifact.get("encrypted"))` at `:548` would still catch the
  metadata claim, not a stray ciphertext file).
- Why it matters: the check no longer proves that plaintext runs store
  plaintext; this was flagged by the Crypto fixer in round 1 and left as a
  low note.
- Required fix: import and use `is_encrypted` from `aegis.crypto` and assert
  `not is_encrypted(path.read_bytes())` for every plaintext file.
- Acceptance check: the assertion fails if an `AEGIS2`-encrypted file appears
  in a plaintext run.

### A2-04 — Low — Stale module docstring in tests/test_job_fence.py

- File: `tests/test_job_fence.py:1-10`.
- Evidence: the docstring says "PostgreSQL is not available in this
  environment, so these tests exercise: the migration SQL text and store API
  signatures..." but the file now contains `PgFenceTests` (lines 1181-1438)
  that run against PostgreSQL when `pg_support.pg_dsn()` is available.
- Why it matters: the file header misdescribes the test coverage and can make a
  reader believe postgres fencing is only string-checked.
- Required fix: update the docstring to list the in-memory/fake tests and the
  PostgreSQL integration tests (skipped locally without a server/`psycopg`).
- Acceptance check: docstring matches the classes in the file.

### A2-05 — Low note — Durable outbox receipts are wired on EventBus only; no shipped service registers a consumer

- Files: `aegis/outbox.py:125-235`, `scripts/pg_smoke.py:78-79`, `aegis/worker.py`
  (no outbox import).
- Evidence: `EventBus.subscribe_durable` and `pump` now use
  `DurableOutboxConsumer`, but no module in `aegis/`, `controlplane/` or the
  worker constructs an `EventBus`; only `scripts/pg_smoke.py` creates one and
  it still uses `bus.subscribe()` (in-memory `DeduplicatingConsumer`).
- Why it matters: the A-04 acceptance wording "production path uses the
  receipt" is true only for a caller that opts in with `subscribe_durable`;
  the repo's own outbox workflow still demonstrates at-most-once in-memory
  delivery. This is not a defect in the receipt implementation itself (tests
  cover duplicate, failure retry, stale reclaim and no rerun after DONE).
- Suggested follow-up (not required to close the wave): switch
  `scripts/pg_smoke.py` to `subscribe_durable` or document in
  `docs/THREAT_MODEL.md`/`README.md` that durable receipts require the
  `subscribe_durable` registration.

## 4. What was NOT verified

- **Live PostgreSQL 16 + pgvector.** No server and no `psycopg` in this VM;
  `PgFenceTests` (and the existing `tests.test_pgstore`/`test_outbox` PG
  classes) skipped. Migrations 0001/0002 execution, `FOR SHARE` fence checks,
  side-effect and receipt SQL are reviewed by reading and left to the CI
  `postgres` job (which now lists `tests.test_job_fence`).
- **Native `cryptography` backend.** Package absent; the 2 native parity tests
  skipped. CI installs `cryptography==44.0.0` and runs them; not run here.
- **Rootless podman / gVisor.** Binaries absent; only builders and fail-closed
  paths were tested. Seccomp blocked-syscall behavior was not adversarially
  profiled.
- **Docker builds, Compose smoke, kind/Kubernetes, Playwright browser E2E,
  GitHub Actions workflows, release signing secret in Actions, live
  OpenAI/Anthropic/GitHub/Neo4j adapters.** Not run here; workflow/E2E checks
  are static or loopback-fake only.
- **Console `npm ci`/typecheck/test/build.** `console/node_modules` absent.
- **Clean release build on a clean checkout of committed tree.** Local release
  tests build in temporary git repos and via `--allow-dirty`; the repository
  itself still has uncommitted Wave 2 changes.

## 5. Verdict

**CHANGES REQUIRED** — fix A2-01 and A2-02 (Medium) before Wave 2 re-review.
A2-03 and A2-04 are low test-quality fixes; A2-05 is a low note. All round-1
Assurance findings are resolved or explicitly capped.
