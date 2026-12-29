# v1.0 round 1 — fix record

Date: 2026-12-29. Sources: `v1-round-1-security.md`, `v1-round-1-assurance.md`,
`v1-round-1-product.md`, `v1-round-1-fix-brief.md`. Every Blocker/High/Medium item and
the listed Low items are addressed below. Verification results are at the end.

## Security findings

| ID | Finding | Fix | Tests / evidence |
|---|---|---|---|
| S-H1 | RoE `external_model_content` ignored by gateway | `aegis/gateway.py`: `ModelGateway.apply_roe` enforces policy on every request (`redacted`: redact required; `none`: no external provider, local allowed redacted; unknown: deny all); `gateway_from_env(..., external_model_content=...)`; `plan --llm` and `triage --llm` pass the signed RoE policy and exit 6 honestly when no provider is allowed | `tests/test_gateway_v2.py`, `tests/test_specialists.py`, `tests/test_cli_v2.py` |
| S-M1 | Approval lookup not tenant-filtered | `Approval.tenant_id` added to signed body (`aegis/models.py`); broker loads by tenant+engagement, policy treats tenant mismatch as `APPROVAL_INVALID`; `create_approval` requires APPROVED RoE and sets tenant; atomic consumption | `tests/test_broker.py` tenant tests, `tests/test_policy.py` |
| S-M2 + A-H1 | `record_proof` accepted one proof, negative impact, failed cleanup, same actor | `aegis/findings.py:record_proof` re-reads both redacted `proof.lab_demo` artifacts in trusted code and requires two distinct proof actions and actors, `impact_demonstrated is True`, `cleanup == "sandbox_destroyed"`, matching rule/asset/finding, independent recording actor; negative tests added | `tests/test_findings.py`, `tests/test_proof.py` |
| S-M3 | Proof actions not bound to a finding | `proof.lab_demo` requires `finding_id`; `ProofRunner` binds finding id into both action params; mismatch rejected before execution | `tests/test_proof.py` |
| S-M4 + A-L1 | Signed baseline signature ignored by `run` | `run`/`run_scan` verify a baseline signature with the loaded key (invalid -> exit 5); unsigned baseline only accepted when explicitly supplied | `tests/test_report_baseline.py`, `tests/test_cli_v2.py` |
| S-M5 | Docker sandbox granted host network/writable host source | Docker backend rejects `network="loopback"` (`DOCKER_LOOPBACK_UNSUPPORTED`) and mounts a temporary copy for writable workspaces | `tests/test_sandbox.py` |
| S-L1 | Go documents with empty `tenant_id` visible to every tenant | Non-admin callers require exact tenant match; empty-tenant documents are admin-only | `controlplane/internal/api/api_test.go` |
| S-L2 | Run-control path did not validate `{id}` | `runIDRe` validation in `handleGetRun` and `handleRunControl` | Go handler tests |
| S-L3 | `skill verify` accepted self-signed pack without trust anchor | CLI requires `--trust-key`/`--trust-file` by default (exit 3); `--allow-untrusted` explicit; library behavior kept | `tests/test_skills.py`, `tests/test_cli_v2.py` |
| S-L4 | Proof lab app identified by text marker only | `proof.lab_demo` requires `source_sha256` equal to the asset app hash and pinned `LAB_APP_SHA256`; lab marker kept; documented | `tests/test_proof.py`, README limits |

Security notes recorded in `docs/THREAT_MODEL.md` and README: kernel-level containment
(no seccomp, shares host kernel), pure-Python crypto not constant-time, SSE `?token=`
operational risk, unauthenticated aggregate `/metrics`, opt-in encryption, metadata
plaintext.

## Assurance findings

| ID | Finding | Fix | Tests / evidence |
|---|---|---|---|
| A-H1 | `record_proof` accepted negative/same-actor proof | Fixed under S-M2 row above | Same |
| A-H2 | Worker ignored job `encrypt_evidence` | `aegis/worker.py` honors payload bool, else worker `--encrypt-evidence` default; passes to `run_scan`; evidence store uses derived key consistently | `tests/test_worker.py` encrypted evidence test |
| A-M1 | Retest environment comparison enforced only by synthetic wrapper | `aegis/retest.py` writes `kind="retest"`, `source_run_id`, real retest digest and comparison; `FindingService._check_fixed` validates wrapper, distinct completed run, all comparison booleans, discovery/retest digests and changed source digest, and stores the actual retest digest; legacy direct-run rule kept; forged-wrapper negative test added | `tests/test_retest.py`, `tests/test_findings.py` |
| A-M2 | Worker evidence root diverged from run evidence root | `run_scan(..., evidence_root=...)` (orchestrator) and worker passes `evidence_root=self.evidence_root`; `JobRunner.evidence_store()` uses the same root | `tests/test_worker.py` run→evidence→transition test |
| A-M3 | Generic transition API/console offered impossible moves | Go returns `409 TRANSITION_REQUIRES_AUTOMATION` for `TRIAGE->VALIDATED` and `RETEST_REQUIRED->FIXED`; console hides those buttons with an explanation; legal-transition helper tests added | Go handler tests, `console/tests/lifecycle.test.ts` |
| A-M4 | Jobs had no lease, reclaim or retry | Migration `jobs.lease_expires_at`; `claim_job`/`renew_job_lease`/`reclaim_expired_jobs` with max attempts; worker heartbeat; `GET /api/v1/jobs/{id}`; `POST /api/v1/jobs/{id}/retry`; console polls job status and shows errors/retry | `tests/test_pgstore.py`, `tests/test_worker.py`, Go tests, console tests |
| A-L1 | Signed baseline not verified on run | Fixed under S-M4 row | Same |
| A-L2 | Fixed `.tmp` filename in Go atomic writes | `writeFileAtomic` uses a unique temp file in the same directory, syncs and renames | Go tests |
| A-L3 | Untrusted skill packs accepted without trust list | Fixed under S-L3 row | Same |
| A-L4 | Worker transition job ignored `from_status` | Worker rejects stale `from_status` with `STALE_STATE`; Go payload includes `from_status` | `tests/test_worker.py` stale-state test |
| A-L5 | Console not clicked through in a browser | Clicked through against the live Go+PostgreSQL+worker stack (see "Console browser check" below) | Manual browser session in this VM |

## Product findings

| ID | Finding | Fix | Evidence |
|---|---|---|---|
| P-B1 | README stale and contradicted v1.0 | `README.md` rewritten for v1.0: status table, four quickstarts, command table, exit codes, outputs, security limits, optional adapters, tests, layout, licence | README |
| P-B2 | Governance docs described v0.1 | `AGENTS.md`, `docs/PRODUCT_CHARTER.md`, `docs/THREAT_MODEL.md`, `docs/UPSTREAM_MAPPING.md`, `docs/LICENSE_DECISION.md`, `docs/PROVENANCE.md`, `docs/review-process.md` updated for v1.0; `docs/ARCHITECTURE_V1.md` linked | Files |
| P-H1 | Third-party licence/provenance records missing | New `THIRD_PARTY_NOTICES.md`; updated `docs/LICENSE_DECISION.md` and `docs/PROVENANCE.md` with Go/React/psycopg/image/test-tool components | Files |
| P-H2 | `.gitignore` missed `.env`/secrets | `.gitignore` covers `.env`, `.env.*` (except `.env.example`), `deploy/secrets/`, `.tools/`, `node_modules`, `console/dist`, private publisher keys and generated skill trust files | `.gitignore` |
| P-H3 | Several features were library-only | CLI commands added: `memory add/search`, `graph export/sync`, `triage`, `plan --llm`; `prove prepare/execute`; `remediate`/`retest`; `watch`; `baseline`; `skill sign/verify`; `mcp serve`; `worker`; console New Run form and Admin users/tokens view. Browser session still needs a user-supplied `BROWSER_DRIVER` and documents `BROWSER_UNAVAILABLE` | CLI help, console, README quickstarts |
| P-H4 | No v1 ADR; ADR-0004 contradicted tree | ADRs 0010 (optional control plane), 0011 (pure-Python Ed25519/AEAD + opt-in encryption), 0012 (namespace sandbox and R3 proof), 0013 (remediation/draft PR/retest policy); AGENTS/charter supersede ADR-0004 for v1 | `docs/adr/0010..0013` |
| P-M1 | No UI/CLI path for runs, users, tokens | Console "New run" form (Runs), Users & tokens admin view; API documented in README Quickstart 4; CLI unchanged for local runs | Console, README |
| P-M2 | Version identity inconsistent | `aegis/__init__.py` = `1.0.0`, README title, console `package.json` `1.0.0`, Go image tags `1.0.0`, stale v0.1 docstrings and SARIF description updated | Files |
| P-M3 | Onboarding docs for new workflows absent | README quickstarts (CLI lab, remediation+retest, R3 proof, control plane+worker+console), command table, exit-code table, optional adapters, skills/README.md, example skills README, examples/README.md, CLI `--help` | Files |
| P-M4 | Observability docs overstated control-plane OTLP | `deploy/README.md` now states the Go control plane exports Prometheus `/metrics` + request logs and no OTLP spans; Python worker/CLI use OTLP; protect `/metrics` | `deploy/README.md` |
| P-M5 | Skills example undocumented, unsigned template | New `skills/README.md` and `skills/examples/aegis-baseline/README.md` explain data-only packs, signing, trust anchor and the unsigned/all-zero template; trust/key files git-ignored | Files |
| P-M6 | Console not viewed in a browser | See "Console browser check" below; documented honestly in README | Manual browser session |

Product lows: `examples/roe.lab.json` window extended and `examples/README.md` says to
regenerate with `scope init`; `docs/review-process.md` covers v1 rounds and ownership;
README includes control-plane/console smoke and baseline/encryption commands; deploy
honesty wording kept in README; GitHub/Neo4j stated as tested against loopback fakes.

## Console browser check (2026-12-29, this VM)

Setup: Go control plane (built from `controlplane/`), real PostgreSQL 16 + pgvector from
`pgserver`, Python worker from `.tools/venv`, lab app on loopback, console `dist` served by
the control plane on the chat preview port (forwarded through the preview hostname).
Chrome session with preview hostname:

- **Login**: login page rendered (CSP header blocked an injected Cloudflare beacon script,
  which is the intended effect); signed in as bootstrap admin, landed on Dashboard with nav
  and role badge.
- **Runs / New run**: opened New run, pasted the approved Ed25519 RoE, filled source asset
  `repo:local/vulnlab`, source root, loopback target URL, enabled evidence encryption,
  clicked Queue run. UI showed queued job id, polled it to `DONE` (attempt 1), then listed
  the run as `COMPLETED` with exit `2`.
- **Findings**: list showed all 12 findings (VALIDATED/REPRODUCED). Finding detail showed
  proof level, evidence links, history, remediation/retest form, and only human-requestable
  transitions (`FIX_READY`, `RETEST_REQUIRED`, `FALSE_POSITIVE`, `ACCEPTED_RISK`,
  `CANNOT_CONFIRM`); no `TRIAGE → VALIDATED` or `RETEST_REQUIRED → FIXED` buttons.
- **Agent tree**: after reload (engagement picker issue below), showed 26 nodes, 49 edges,
  1 run, 12 findings; Graph view requires a selected engagement.
- **Approvals** and **Users & tokens** views rendered. A defect found: the engagement
  picker was stale after a run created the engagement; fixed in `console/src/App.tsx`
  (engagement list refreshes every 4 s while signed in). The fix was rebuilt and unit-tested;
  the refreshed picker was not re-clicked in the browser after the rebuild.
- Direct click via the browser tool did not change the hash on list links (a coordinate
  offset in the remote browser); JS `.click()` and hash navigation worked. Not a console
  logic defect observed.
- Remaining unverified: remediation/retest/approval job submission clicks and visual polish
  at other screen sizes were not exercised in the browser.

## Verification (2026-12-29, after fixes and doc rewrite)

- `python3 -m unittest discover -s tests -t .` — **702 tests OK** (8 PostgreSQL-only tests
  skipped without psycopg).
- `.tools/venv/bin/python -m unittest tests.test_pgstore tests.test_outbox
  tests.test_memory` — **43 tests OK** against real PostgreSQL 16.2 + pgvector 0.6.2.
- Go (`.tools/go/bin/go`): `go test ./...`, `go vet ./...`, `go build ./...` — **OK**.
- `.tools/venv/bin/python controlplane/scripts/integration_smoke.py` — **OK**.
- `.tools/venv/bin/python scripts/full_stack_smoke.py` — **OK**
  (`{"ok": true, "findings_total": 12, "validated": 12, "events": 61, "graph_nodes": 26}`).
- Console: `npm run typecheck`, `npm run build`, `npm test` — **OK** (8 tests; rebuilt after
  the engagement-refresh fix).
- `tests.test_deploy_manifests` — **24 tests OK**.

## Remaining notes (not required changes)

- Pure-Python Ed25519/ChaCha20-Poly1305 are not constant-time; sandbox has no seccomp and
  shares the host kernel; R0/R1 tools run in-process.
- Evidence encryption is opt-in; metadata/reports/stores are plaintext with owner-only
  permissions; no key rotation or retention job.
- Neo4j, GitHub draft PR, LLM providers and OTLP export are tested against loopback fakes;
  Docker/Kubernetes assets were not built or applied here; no live browser driver ships.
- Control plane is single-tenant `default`; SSE `?token=` may appear in access logs; `/metrics`
  is unauthenticated aggregate data.
- A late-finishing worker can overwrite a reclaimed job attempt (no fencing token).
- The console engagement picker refresh fix was verified by typecheck/build/unit tests but
  not re-clicked in the browser.
