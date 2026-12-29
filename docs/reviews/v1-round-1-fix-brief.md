# v1.0 round 1 — fix brief

Date: 2026-12-29. Sources: `v1-round-1-security.md`, `v1-round-1-assurance.md`,
`v1-round-1-product.md`. Fix every Blocker, High and Medium item. Low items are fixed
where listed below. Existing behavior and tests must keep working unless a test
asserts an old behavior that the brief explicitly changes (then update that test
with the same intent and report it). The orchestrator owns docs/README/AGENTS/models.py
and the shared version bump.

## Orchestrator (already applied)

- `aegis/models.py`: `Approval.tenant_id` (default `"default"`) added to the signed
  `body_dict()`.
- `aegis/runner.py`: `run_scan(..., evidence_root=None)` added; default stays
  `<out_dir>/evidence-store`.
- `.gitignore`: `.env`, `.env.*` (except `.env.example`), `deploy/secrets/`,
  publisher keys and generated skill trust files.
- `aegis/__init__.py`: version `1.0.0`.
- Docs, README, AGENTS, CHARTER, THREAT_MODEL, UPSTREAM_MAPPING, LICENSE_DECISION,
  PROVENANCE, THIRD_PARTY_NOTICES, ADR 0010–0013, review process: orchestrator.

## TrustFix — `aegis/broker.py`, `aegis/policy.py`, `aegis/findings.py`, `aegis/proof.py`, `aegis/tools_active.py`, `aegis/sandbox.py`, `aegis/retest.py` + their tests

- **S-M1 tenant-bound approvals.** `create_approval` sets `tenant_id=self.roe.tenant_id`
  and requires `roe.status == "APPROVED"`; broker loads approvals with
  `tenant_id=action.tenant_id, engagement_id=action.engagement_id`; `_approval_from_dict`
  parses `tenant_id`; policy only accepts approvals whose `tenant_id == roe.tenant_id`
  (and treats mismatched rows as `APPROVAL_INVALID`). Add a test where tenant A's
  approval cannot authorize tenant B's identical action.
- **A-H1 + S-M2 proof evidence must be checked in the trusted layer.** `record_proof`
  must require at least two distinct `proof.lab_demo` action ids, each backed by a
  `proof.lab_demo` artifact from a different action. Load the redacted evidence text
  (`self.evidence_store.get_redacted_text`), parse JSON, and require for each proof:
  `impact_demonstrated is True`, `cleanup == "sandbox_destroyed"`, `rule_id` matches the
  finding's `location.rule_id`, `asset` matches the finding asset, `finding_id` matches
  the finding, and the proof artifacts come from distinct actions and distinct
  `source.actor` values (prover vs verifier). The recording actor must differ from
  `finding.created_by` and from the prover artifact's `source.actor`. If
  `verification_action_id` is given it must be one of the proof action ids. Add negative
  tests: false impact, failed cleanup, wrong rule/asset/finding, one proof + one
  `code.scan`, same actor for both proofs.
- **S-M3 proof actions bound to the finding.** Add required `finding_id` parameter to
  `proof.lab_demo` (schema + validation + output + `ProofRunner` actions); reject a
  mismatch before executing (`ToolError("FINDING_MISMATCH")` or the action schema) and
  in `ProofRunner`/`record_proof`. Tests: proof prepared for finding A cannot prove B.
- **S-L4 pinned lab app hash.** Add required `source_sha256` parameter to
  `proof.lab_demo` (with `finding_id`). Define `LAB_APP_SHA256` as the current sha256 of
  `labs/vulnerable_app/app.py`; the tool requires the asset app file hash to equal both
  the parameter and the pinned constant (in addition to the marker string). `ProofRunner`
  computes the app hash from the asset root when preparing actions. Tests: tampered lab
  copy or wrong hash rejected. (If the lab app is ever edited, update the constant and
  document it.)
- **S-M5 Docker sandbox.** Reject `network="loopback"` for the Docker backend with
  `SandboxUnavailable("DOCKER_LOOPBACK_UNSUPPORTED")`; for `writable=True` copy the cwd
  into a temp directory and mount the copy `:rw` (delete after), never the host cwd.
  Update command-construction tests.
- **A-M1 retest comparison owned by `FindingService`.** Change `RetestWorker` so the
  wrapper `runs` doc has `kind="retest"`, `status="COMPLETED"`, `source_run_id` = the
  real retest scan run, `environment_digest` = the real retest digest,
  `comparison={asset_match, target_url_match, tool_versions_match, source_changed,
  discovery_digest, retest_digest, discovery_source_digest, retest_source_digest}`, and
  `finding.retest_run_id` = the wrapper id. `findings._check_fixed` must validate: the
  referenced run exists/COMPLETED/same engagement+tenant/distinct from discovery; if
  `kind == "retest"` then `source_run_id` exists, is COMPLETED, same engagement/tenant;
  all comparison booleans are True; `comparison.discovery_digest ==
  finding.discovery_environment_digest`; `comparison.retest_digest ==
  retest_environment_digest == run.environment_digest`; discovery and retest source
  digests differ; else (legacy direct run without `kind`) keep the old rule that run
  `environment_digest` equals discovery digest and the supplied retest digest. Never
  copy the discovery digest into `finding.retest_environment_digest`; store the actual
  retest digest. Update retest/e2e tests and add a forged-wrapper negative test.

## PlatformFix — `aegis/worker.py`, `aegis/pgstore.py`, `migrations/0001_init.sql`, tests/test_worker.py, tests/test_pgstore.py

- **A-H2 honor job `encrypt_evidence`.** Effective encryption = payload value when
  present (must be bool), else worker `--encrypt-evidence` default. Pass it to
  `run_scan`. Worker evidence store must derive/use the cipher key consistently so
  evidence created by the worker can be read/verified; run artifacts remain readable
  when encryption is off. Add tests: payload true forwarded and evidence files start
  with `AEGIS1`; payload false with worker flag on? Document flag as default, payload
  overrides.
- **A-M2 single shared evidence root.** Worker passes `evidence_root=self.evidence_root`
  to `run_scan` and uses the same root for `JobRunner.evidence_store()`. Add a test that
  scans through `JobRunner` and then verifies the run artifact and performs an
  evidence-checking transition from the worker evidence store.
- **A-M4 job leases, reclaim, retry.** Migration: add `lease_expires_at timestamptz` to
  `jobs` (idempotent `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`). `claim_job` takes
  `lease_seconds=60`, sets `lease_expires_at=now()+lease`; add
  `renew_job_lease(job_id, worker_id, lease_seconds=60) -> bool`;
  `reclaim_expired_jobs(max_attempts=3) -> dict` requeues expired RUNNING jobs with
  attempts < max (reset status QUEUED, clear worker/lease) and marks the rest FAILED
  (`LEASE_EXPIRED`). Worker runs reclaim at startup and each poll while idle; runs a
  daemon heartbeat thread during job execution. Add `get_job(job_id)` / `list_jobs` if
  missing. Tests: stale claim reclaimed, max attempts fails, lease renewed, concurrent
  claim still exclusive.
- **A-L4** `finding_transition` job checks `payload["from_status"]` when present: if
  the finding's current status differs, fail the job with `STALE_STATE` without
  transitioning.

## GoFix — `controlplane/**`, `schemas/openapi.yaml`

- **S-L1** tenant filter: non-admin callers require exact tenant match; a document with
  empty `tenant_id` is visible only to admin. Add a test.
- **S-L2** validate `{id}` with `runIDRe` in `handleGetRun` and `handleRunControl`
  before using it in a file path; 404 on mismatch. Test.
- **A-M3** reject human-only automation edges: `POST /api/v1/findings/{id}/transition`
  returns 409 `TRANSITION_REQUIRES_AUTOMATION` for `TRIAGE -> VALIDATED` and
  `RETEST_REQUIRED -> FIXED` (Verifier and RetestWorker own these). Keep other legal
  edges. Update OpenAPI and tests.
- **A-M4** expose `GET /api/v1/jobs/{id}` (authenticated; viewer+ read) returning job
  id/kind/status/attempts/worker_id/timestamps/error/lease_expires_at, and
  `POST /api/v1/jobs/{id}/retry` (operator/admin) for FAILED jobs -> QUEUED attempts 0.
  Update OpenAPI, tests.
- **A-L2** `writeFileAtomic` uses `os.CreateTemp` in the target dir (unique name) +
  fsync + rename + cleanup.
- **Product M1 backend support:** confirm existing user/token endpoints are enough for
  the console (list users `GET /api/v1/users` exists; add `GET /api/v1/tokens` if
  missing; list API tokens without revealing token values). Update OpenAPI/tests.
- Keep all existing tests and the integration smoke passing.

## ReasoningFix — `aegis/gateway.py`, `aegis/providers.py`, `aegis/specialists.py` + tests

- **S-H1 enforce RoE `external_model_content`.** Add `external: bool` to providers
  (`OpenAICompatibleProvider`/`AnthropicProvider` True; `OllamaProvider`/`StaticProvider`
  False; missing attribute on a custom fake is treated as external True, unless the
  gateway is constructed with `external_model_content=None` for legacy library use).
  Add `ModelGateway(..., external_model_content: str | None = None)` and
  `apply_roe(roe)` / `gateway_from_env(env=None, *, external_model_content=None)`.
  Rules when a policy is set:
  - `"redacted"`: external providers allowed; messages are redacted; unredacted mode is
    refused for external providers.
  - `"none"`: external providers are refused before any network call
    (`ProviderUnavailable("MODEL_CONTENT_POLICY_DENIED")`); local providers (external
    False) are allowed and messages are still redacted.
  - any other value: refuse all providers (`MODEL_CONTENT_POLICY_DENIED`).
  Keep legacy behavior when policy is None so existing direct-gateway tests pass, and
  document that production entry points always set the policy.
- Specialists accept optional RoE/policy via their gateway; no specialist may bypass
  gateway policy. Add tests with fake external/local providers proving no call happens
  when denied.
- DeliveryFix will pass `roe.external_model_content` in CLI `plan --llm` and
  `triage --llm`; coordinate through this API.

## DeliveryFix — `aegis/cli.py`, `aegis/baseline.py`, `aegis/skills.py`, `aegis/runner.py` (baseline signature check only), `aegis/watch.py` if needed, tests/test_cli*.py, tests/test_skills.py, tests/test_report_baseline.py

- **S-M4 + A-L1 signed baseline.** In `run`/`run_scan` path: if a baseline contains
  `"signature"`, verify it with the loaded signing key via `verify_baseline`; mismatch
  fails closed with `EXIT_INVALID` and an error like `BASELINE_SIGNATURE_INVALID`. A
  baseline without a signature keeps the explicit-operator-file behavior and is
  documented as unsigned. Add a tamper test through `run_scan`/CLI.
- **S-L3 skill trust.** `aegis skill verify` without `--trust-key`/`--trust-file` must
  not exit 0 as if trusted: require a trust anchor by default, add `--allow-untrusted`
  to get exit 0 with `trusted: false` and a warning field; keep `load_skill` library
  behavior. Update tests/help/README notes (docs are orchestrator's).
- **S-H1 CLI policy.** `plan --llm` and any new `triage --llm` construct the gateway
  with the RoE's `external_model_content` policy; if no provider is permitted, exit 6
  with an honest error and no call.
- **Product H3 user-facing entry points** (library adapters were unreachable):
  - `aegis memory add --store DB --tenant T --engagement E --kind K --content TEXT|
    --file F [--actor A]` and `aegis memory search --store DB --tenant T --query Q
    [--engagement E] [--top-k N]` using `SQLiteMemoryStore` (Postgres store optional via
    `--store-dsn` if easy; SQLite is the default adapter). JSON output. Memory is
    advisory only.
  - `aegis graph export --store DB --engagement ID [--out FILE]` using
    `GraphRepository`; `aegis graph sync --store DB --engagement ID` uses `Neo4jSync`
    with URL/username/password from env (`AEGIS_NEO4J_URL`, `AEGIS_NEO4J_USERNAME`,
    `AEGIS_NEO4J_PASSWORD`; never argv); honest error if unset. JSON output.
  - `aegis triage --roe --key --store --finding-id ID [--llm]` using
    `TriageSpecialist` with the gateway policy; deterministic fallback summary from the
    finding when `--llm` is absent; never changes finding state.
  - Browser session usage: document in help/docstring that `browser.session` needs
    `BROWSER_DRIVER` (or a packaged driver); no fake browser.
- **Product M3** add `--help` text for new commands, including exit codes; note
  `run --resume`/pause/cancel behavior in help.
- Keep existing tests passing and report exact commands/counts.

## FrontendFix — `console/**`

- **A-M3** hide/disable `TRIAGE -> VALIDATED` and `RETEST_REQUIRED -> FIXED` in the
  finding UI with an explanation that the Verifier/retest worker owns them (automated).
  Add a helper test for the legal human transitions list.
- **A-M4 + M3** show job status after enqueue: poll `GET /api/v1/jobs/{id}` and display
  queued/running/done/failed with error; surface failures instead of silently ignoring.
- **Product M1** add a "New run" form in Runs for operators (paste approved RoE JSON,
  source asset, source root, target URL, fail_on; POST `/api/v1/runs`, show run/job id)
  and a Users/Tokens admin view (list/create users; list/create/delete tokens; never
  show stored tokens after creation). Role-gated. Update console README.
- Run `npm run typecheck`, `npm run build`, `npm test`; ensure `console/dist` is fresh.
- Do not edit Go code; use the endpoints in `schemas/openapi.yaml` (GoFix adds
  `/jobs/{id}` and `/jobs/{id}/retry` to the same paths; read the Go handlers if shape
  questions arise).

## Definition of done

Each agent reports files, commands, pass/fail counts, and any gaps. The orchestrator
then runs the full Python suite, Go tests, venv PostgreSQL tests, full-stack smoke,
console build, and starts round 2 review.
