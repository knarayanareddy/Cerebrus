# AEGIS v2 Wave 4 — binding contract (V2-11..V2-15)

Date: 2026-12-30. Binding for Wave 4. Extends `docs/ARCHITECTURE_V1.md`,
`docs/ARCHITECTURE_V2.md` and ADR-0014. Stdlib Python core only; optional
adapters fail closed. No trust weakening. No change to `aegis/models.py` in this
wave; if a change looks necessary, stop and report to the orchestrator (it
needs an ADR).

**V3 addendum (2026-12-31):** V3-01 tightened proof harness semantics under
contract `aegis-proof-v2`. The current behavior is defined in
`docs/ARCHITECTURE_V3_ADDENDUM.md`: `xss_canary`/`reflected_canary`/`sql_canary`
cap at `REPRODUCED`, `auth_diff` caps at `CORROBORATED`, all four are
`impact_capable=False`, and `record_proof()` rejects their impact claims. Only
`proof.lab_demo` currently reaches `IMPACT_DEMONSTRATED`; class-specific
browser-execution and two-identity IDOR impact oracles are deferred to
V3-04/V3-06. V3-07 also adds fail-closed frontier store capabilities and
append-only audit-gap markers (see the addendum).

## Shared rules

- Work only on authorized lab/loopback targets. Every tool action still goes
  through `ActionBroker.execute` + `policy.evaluate_action`.
- Facts, memory, planners, specialists, proof plugins and LLM output never mint
  findings, approvals, scope, proof levels or trust flags. The trusted
  `FindingService.record_proof()` still requires two distinct proof actions,
  two actors, valid in-scope evidence, `impact_demonstrated: true`,
  `cleanup: sandbox_destroyed`, and matching rule/asset/finding; under V3 only
  an impact-capable proof plugin (currently pinned `proof.lab_demo`) may supply
  `impact_demonstrated: true` (see `docs/ARCHITECTURE_V3_ADDENDUM.md`).
- No secrets in findings, observations, reports, logs, prompts/audits or
  telemetry. Redact first. Do not print or commit keys/tokens.
- Do not weaken trusted checks, tests, or honesty labels to close an item.
- Anything that needs Docker, Kubernetes, PostgreSQL/pgvector, live GitHub,
  live providers, real browser, real external tool binaries or GitHub Actions
  runs cannot be run in this VM. Label it **unverified** in docs and record a
  **cap**; do not claim it was run. Loopback fakes are not live tests.
- Do not edit shared files owned by the orchestrator: `aegis/models.py`,
  `README.md`, `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md`,
  `docs/THREAT_MODEL.md`, `docs/PRODUCT_CHARTER.md`, `AGENTS.md`,
  `docs/ARCHITECTURE_V4.md`, `docs/reviews/**` (except the fresh critics),
  or files owned by another expert row below.

## Implementer file ownership

| Item | Expert | Files owned (edit/create only these) |
|---|---|---|
| V2-11 | Proof & Fix | `aegis/static_analysis.py` (new), `aegis/proof.py`, `aegis/proof_harnesses.py`, `aegis/tools.py`, `aegis/remediation.py`, `aegis/forge.py`, `aegis/retest.py`, `aegis/specialists.py`, `aegis/findings.py`, `tests/test_{proof_plugins,static_analysis,behavioral_regression}.py` (new), `tests/test_{proof,proof_harness,remediation,forge,retest,tools,specialists,findings}.py` |
| V2-12 | Evaluation | `benchmarks/**`, `releases/benchmarks/**` (new), `docs/EVALUATION.md`, `docs/UPSTREAM_MAPPING.md`, `tests/test_benchmark_{schema,publish}.py` |
| V2-13 | Control Plane & Identity | `controlplane/**`, `console/src/sse.ts`, `schemas/openapi.yaml`, `migrations/0004_identity.sql` (new), `aegis/evidence.py`, `scripts/retention_job.py` (new), `scripts/rotate_keys.py` (new), `deploy/tls/**` (new), `deploy/.env.example`, `deploy/README.md`, `deploy/k8s/**`, `deploy/docker-compose.yml`, `tests/e2e/fake_controlplane.py`, `tests/test_{retention_job,tenancy_v2}.py` (new), `tests/test_release_artifacts.py`, `docs/OPERATIONS.md` (new) |
| V2-14 | Adversarial QA | `fuzz/**` (new), `security/**` (new), `scripts/scan_secrets.py` (new), `scripts/check_go_coverage.py` (new), `tests/test_fuzz.py` (new), `tests/test_compat_upgrade.py` (new), `tests/fixtures_compat/**` (new), `controlplane/internal/api/fuzz_test.go` (new Go test only), `controlplane/internal/auth/fuzz_test.go` (new Go test only), `.github/workflows/**`, `docs/SUPPLY_CHAIN.md` (new) |
| V2-15 | Scale & Drills | `scripts/scale_benchmark.py` (new), `scripts/chaos_drill.py` (new), `tests/test_scale_chaos.py` (new), `docs/DRILLS.md` (new), `docs/BENCHMARKS.md` (new), `docs/RELEASE.md` |

## V2-11 — behavioral proof plugins, general autofix, idempotent draft PRs

Acceptance checks from `docs/ROADMAP_V2.md`:
1. Each proof declares preconditions, control result, impact result, cleanup,
   and artifact hashes; failed cleanup blocks success.
2. Regression tests fail before and pass after for the same behavioral reason
   on a clean rebuild.
3. Unsupported fixes report `UNSUPPORTED` and never create `FIX_READY`.
4. A retried PR publish returns the same draft PR; tested against a real test
   repo in CI, labeled unverified until then.

Requirements:
- Add a per-class proof plugin registry (dataclass/contract) in `aegis/proof.py`
  or `aegis/proof_harnesses.py` with explicit `preconditions`, `setup`,
  `control`, `exploit`, `cleanup`, `evidence_contract` and artifact-hash
  fields. Keep existing `proof.lab_demo` behavior and `SUPPORTED_HARNESSES`
  (`xss_canary`, `sql_canary`, `reflected_canary`, `auth_diff`); unsupported
  classes still fail closed with `PROOF_UNAVAILABLE`.
  **V3-01 update:** the registry now uses contract `aegis-proof-v2` with
  `max_proof_level` and `impact_capable` metadata. The four harnesses are
  non-impact-capable (`xss_canary`/`reflected_canary`/`sql_canary` cap at
  `REPRODUCED`; `auth_diff` caps at `CORROBORATED`); `record_proof()` rejects
  their impact claims, and only `proof.lab_demo` currently reaches
  `IMPACT_DEMONSTRATED`. `aegis-proof-v1` payloads fail closed. Browser and
  two-identity IDOR impact oracles are deferred to V3-04/V3-06.
- Harness output/envelope must include the contract fields (`preconditions`,
  `control_result`, `impact_result`, `cleanup`, `artifact_hashes`) and
  `FindingService.record_proof()` must continue to reject anything with
  `cleanup != "sandbox_destroyed"` or missing/mismatched hashes. Do not weaken
  the existing two-action/two-actor/rule/asset/finding checks. Under V3, weak
  harness evidence is reproduction/corroboration only and cannot satisfy the
  `IMPACT_DEMONSTRATED` upgrade.
- Add AST-based static rules in new `aegis/static_analysis.py` and wire them into
  `scan_text` (stdlib `ast`, fail closed on syntax errors). Rules must not
  change the current lab fixture finding counts. Use new rule IDs
  (`AEGIS-AST-*`). Update `ruleset_version` only if you update every affected
  test expectation honestly (never delete/weaken tests).
- Make generated remediation regression tests run against the **unpatched**
  worktree first (must fail for the finding reason) and then against the
  patched worktree (must pass); record `regression_test_failed_on_original`
  and block `VERIFIED`/`FIX_READY` if the test passes before the patch or fails
  after it. Unsupported rules still reject with `UNSUPPORTED_RULE` and never
  create `FIX_READY`.
- Strengthen `PatchSpecialist` advisory review: enforce all `PatchConstraints`
  (files, lines, dependencies), reject diffs containing secrets (redaction
  check), and keep deterministic fixers authoritative. Add tests for accepted
  and rejected proposals.
- Ensure `LocalGitForge` and `GitHubDraftForge` return the same draft PR on a
  retried publish for the same remediation/commit/branch, never duplicate or
  merge, and refuse closed/non-draft PRs. Add a loopback-fake retry test. Label
  live GitHub publish unverified (CI-only cap).

## V2-12 — publish frozen comparative results and close the loop

Acceptance checks from `docs/ROADMAP_V2.md`:
1. Claims of comparability cite versioned results by use case.
2. No aggregate score hides unsupported classes or incomplete runs.
3. Failure list feeds new roadmap items; no item is closed without a passing check.

Requirements:
- Add `benchmarks/publish_result.py` (stdlib only): validate a result JSON with
  the existing schema checker, require `tracks_requested`/`tracks` separation,
  write an immutable result file under
  `releases/benchmarks/<version>/<suite_id>-<commit>.json` plus a `.sha256`
  checksum and a small metadata/README note; refuse overwrite, traversal,
  symlinks and schema-invalid input. Expose a `--check` mode.
- Run the deterministic local smoke benchmark now and publish one frozen local
  result under `releases/benchmarks/` with its SHA-256. Keep `unsupported`
  (`lab_idor_unsupported`), `incomplete` and `error` counts visible in the
  published summary. Do not invent reference-baseline or XBOW results.
- Update `docs/EVALUATION.md`: frozen-result layout, publication command,
  checksum verification, failure-list -> roadmap-item flow, and the explicit
  cap that reference-project baselines (Decepticon/PentAGI/ARTEX/Strix) and
  the XBOW 104-challenge track were **not run** here (no comparative claim).
- Update `docs/UPSTREAM_MAPPING.md` to reflect Wave 4 delivered/partial status
  honestly, with a pointer to the frozen local result and the still-unverified
  reference baselines.
- Add tests for publish/refuse-overwrite/checksum/separation checks in
  `tests/test_benchmark_publish.py`. Update `benchmarks/README.md`.

## V2-13 — identity, multi-tenant isolation, production data controls

Acceptance checks from `docs/ROADMAP_V2.md`:
1. Cross-tenant tests cover every query, job payload, evidence key, and
   memory/graph lookup.
2. Default browser flows never put tokens in URL query strings.
3. Production docs include backup/restore, incident response, revocation, and
   key rotation drills.

Requirements:
- **SSE stream tickets:** replace `?token=` with a short-lived, single-use,
  tenant/engagement/user/role-bound stream ticket minted by an authenticated
  endpoint (for example `POST /api/v1/events/ticket`), consumed atomically,
  expiring quickly, rejected on reuse/expiry/wrong engagement. Keep
  `Authorization: Bearer` accepted for non-browser clients. Reject `?token=`
  (401) and never log ticket/token values. Update the console (`console/src/sse.ts`)
  and the E2E fake control plane to fetch and use a ticket; never put tokens in
  URL query strings. Update Go tests and `docs/OPERATIONS.md`.
- **Metrics protection:** `/metrics` must not be anonymous. Require an admin
  bearer token or a configured metrics token (`AEGIS_METRICS_TOKEN` env, fail
  closed when neither matches). Update tests, deploy examples/ConfigMap/
  Compose env examples and Prometheus scrape example (do not commit secrets).
- **MFA:** implement stdlib TOTP MFA (RFC 6238) for local accounts with enroll/
  confirm and login challenge flow (short-lived single-use challenge, replay
  protection), additive migration `migrations/0004_identity.sql`, and tests
  for valid/invalid/replayed codes. If any part cannot be completed safely,
  stop and record it as an explicit cap instead of claiming it.
- **OIDC/SAML:** full external IdP integration is out of scope for this wave
  unless you can deliver it safely with tests; document it as an explicit cap
  in `docs/OPERATIONS.md` (not implemented, no claim).
- **Tenancy:** add cross-tenant tests for every REST route, events/SSE ticket
  binding, GraphQL query, and memory/graph lookups (Python test file
  `tests/test_tenancy_v2.py` for memory/graph/store, Go tests for API). Fix any
  cross-tenant leak found without weakening tests.
- **Data controls:** add explicit operator-driven retention/deletion support
  (`aegis/evidence.py` retention candidate planning; `scripts/retention_job.py`
  dry-run by default, `--apply` requires confirmation, uses data-class defaults
  and RoE raw override, refuses symlinks/out-of-root paths) and a key-rotation
  helper `scripts/rotate_keys.py` that wraps `EvidenceStore.rekey`/CLI safely
  (no key values printed or committed). Add tests.
- Add `docs/OPERATIONS.md` with backup/restore, incident response, token/
  session/approval revocation, and key rotation drills. Add TLS examples under
  `deploy/tls/` and document them in `deploy/README.md`. These drills are
  documented/unverified here unless actually run locally (label honestly).

## V2-14 — adversarial, compatibility, and supply-chain testing

Acceptance checks from `docs/ROADMAP_V2.md`:
1. Fuzz corpora and crashes are versioned, reproduced in CI, and run for bounded
   time per change plus longer scheduled runs.
2. Race and coverage jobs gate critical packages with justified thresholds.
3. Dependency, secret, and image scans fail on defined severity with an
   exception registry.
4. Each release verifies evidence and state from the previous release.

Requirements:
- Add `fuzz/` with versioned corpora and a bounded stdlib runner
  (`fuzz/run_fuzz.py --seconds N`) covering URL/scope canonicalization,
  signatures/crypto, evidence bundles, MCP/JSON-RPC parsing and JSON payloads
  (GraphQL fuzzing can be Go seed-corpus tests). Any crash must be saved under
  `fuzz/crashes/` with a reproducible command; no crashes are committed from
  this run unless one actually occurs (fix real crashes instead).
- Add Go deterministic fuzz/seed tests in new
  `controlplane/internal/api/fuzz_test.go` and
  `controlplane/internal/auth/fuzz_test.go` (do not edit other Go files).
- Add `tests/test_fuzz.py` (bounded deterministic run) and
  `tests/test_compat_upgrade.py` with small versioned fixtures under
  `tests/fixtures_compat/` that verify old signed evidence/bundles and stored
  state still read/verify with current code. Add `fuzz/README.md` and
  `docs/SUPPLY_CHAIN.md` (severity policy, exception registry, upgrade policy).
- Add `security/exception_registry.json` and `security/coverage_thresholds.json`
  with justified critical-package thresholds. Add `scripts/scan_secrets.py`
  (stdlib secret scan with allowlist/exceptions) and
  `scripts/check_go_coverage.py` (parses `go test -coverprofile`, fails below
  thresholds).
- Update `.github/workflows/ci.yml` and add `.github/workflows/security.yml`
  (pinned actions only; use existing pinned action SHAs where possible) with:
  bounded fuzz job, Go `-race` job, Go coverage gate, dependency scans
  (`pip-audit` and `govulncheck` pinned), secret scan, image scan (trivy pinned)
  and scheduled longer fuzz. Workflows are structural here and **unverified**
  until CI runs; label that in docs.

## V2-15 — multi-worker scale and operational drills

Acceptance checks from `docs/ROADMAP_V2.md`:
1. Chaos matrix passes with no stale writes or duplicate remote objects.
2. Published performance numbers come from the recorded benchmark run.
3. Release checklist and rollback drill are executed and recorded for each tag.

Requirements:
- Add `scripts/scale_benchmark.py`: deterministic small/medium/large synthetic
  repositories, measure source digest/scan throughput and peak memory
  (`time.perf_counter`, `tracemalloc`, stdlib only), write a JSON result. Run it
  locally and record the real numbers in `docs/BENCHMARKS.md` (state commit,
  date, interpreter/OS, method and that numbers are local SQLite/CPU-bound, not
  a production or PostgreSQL claim).
- Add `scripts/chaos_drill.py` (stdlib, SQLite/local only) covering: concurrent
  workers/reclaim storm, stale fence writes, store reopen/DB restart simulation,
  clock skew, expired approval mid-execution and backup/restore round-trip, plus
  duplicate remote object guard via forge idempotency or side-effect ledger.
  Write a matrix JSON with each scenario pass/fail and evidence. Run it locally
  and record the result in `docs/DRILLS.md`.
- Add `tests/test_scale_chaos.py` verifying the matrix passes and no stale
  fences/duplicates occur. Update `docs/RELEASE.md` section 5 with the recorded
  local SQLite drill evidence and the explicit cap that live PostgreSQL, Docker,
  Kubernetes and remote GitHub drills remain unverified until CI/real host.
- Keep all scripts loopback/local only, no network, no secrets.

## Verification and honesty

- Full suite (Python 3.12+): `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
- Go: `cd controlplane && go test ./... && go vet ./... && go build ./...`
- Benchmark: `python3 benchmarks/run_benchmark.py --out /tmp/aegis-benchmark.json`
- Each expert runs its own targeted tests and reports exact commands/results.
- Caps to record in docs and the loop summary: reference baselines/XBOW not
  run; GitHub Actions/CI, Docker/Compose/kind, live PostgreSQL/pgvector, live
  GitHub, real provider/browser/tool binaries not run here; OIDC/SAML not
  implemented unless delivered; live multi-worker PostgreSQL scale not run.
- Do not claim "production ready", "autonomous red team", or "better than all
  four". C2, persistence, lateral movement, credential dumping, destructive
  actions and real-data exfiltration stay rejected by the charter.
