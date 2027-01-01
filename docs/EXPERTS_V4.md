# Cerebrus — AEGIS V4 Expert Panel and Review Loop

Date: 2027-01-01. This file sets up the domain experts for `docs/ROADMAP_V4.md`
and extends `docs/review-process.md` and `docs/EXPERTS_V3.md`. Same rules apply:
cite files/lines or commands, separate proven defects from unverified states,
never weaken trusted checks/tests, and label anything not run here as
unverified.

## 1. Why a fresh V4 panel

The three 2027-01-01 ZIP reviews agree that the trust spine is strong and that
proof semantics, isolation/crypto defaults, live verification, browser/traffic
tooling, default-path tools, autonomy, control-plane scale, packaging and
comparative evidence remain gaps. Existing V3 records cover Waves 1–2 and leave
Waves 3–4 open. V4 uses new domain owners and fresh critics who did not write
the code or fixes they review; critics use the same lens as the ZIP reviews:
security architecture, correctness/assurance, and product/provenance.

## 2. Implementer experts (domain owners)

Ownership is **wave-specific and one-writer-per-file**. Each expert is the
exclusive writer of the files in its row only during the wave(s) named. If
another item needs a file owned by another expert, the file owner or
orchestrator applies an interface request; no two experts write the same file
in one wave. Shared files (`aegis/models.py`, `AGENTS.md`,
`docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`, `docs/ARCHITECTURE_V4_ADDENDUM.md`,
`docs/reviews/*`) stay with the orchestrator unless a row names them.
Changes that touch `aegis/models.py` require a deliberate contract change
documented in the addendum/`docs/ARCHITECTURE_V1.md` with an ADR.

| Expert | Domain | Owns | V4 items |
|---|---|---|---|
| Truth & Claims | Claim accuracy, capability ledger, provenance wording | `README.md`, `docs/{UPSTREAM_MAPPING,EVALUATION,RELEASE,PROVENANCE}.md`, `tests/test_release_artifacts.py` | V4-01, V4-05 |
| Verification Semantics | Proof levels, independent verification, dynamic oracles | `aegis/agents.py`, `aegis/findings.py` (verification/proof sections), `aegis/proof.py`, `aegis/proof_harnesses.py`, `aegis/tools_active.py`, `labs/vulnerable_app/**`, `tests/test_{agents,findings,proof*}.py` | V4-02, V4-08 |
| Runtime & Crypto | Native crypto, sandbox/seccomp/rootless, isolated parsing, startup preflight, persistent sessions | `aegis/crypto.py`, `aegis/sandbox.py`, `aegis/tools.py`, `aegis/static_analysis.py` (Wave 1 scanner hooks only), `aegis/taint_analysis.py` (Wave 1 scanner hooks only), `aegis/runner.py` (isolation hooks), `aegis/worker.py`, `aegis/cli.py` (Wave 1 startup preflight), `aegis/sessions.py` (PTY/session work), `deploy/docker/{worker,controlplane}.Dockerfile`, `deploy/k8s/**`, `deploy/security/**`, `tests/test_{crypto*,sandbox*,sessions,v4_runtime_hardening,parser_isolation}.py`, new adversarial tests | V4-03, V4-08 |
| Data & Live Verification | Migrations, live PostgreSQL/CI evidence, pinned-source ledger | `aegis/pgstore.py`, `migrations/**`, `.github/workflows/**`, `scripts/{pg_smoke,compose_smoke,kind_smoke,full_stack_smoke,live_adapter_smoke}.py`, `docs/pinned-sources.lock`, `tests/test_{pgstore,outbox,memory}.py` | V4-04, V4-05 |
| Browser & Traffic | TLS MITM proxy, Playwright driver, sessions, replay, auth matrix, console | `aegis/proxy.py`, `aegis/egress.py`, `aegis/evidence.py` (artifact hooks), `deploy/docker/{proxy,browser}/**`, `deploy/tls/**`, `console/**`, `tests/test_{proxy,browser}.py`, `tests/e2e/**`; `aegis/tools_active.py` browser/proxy handlers only via orchestrator request to the sole writer (Verification Semantics) | V4-06 |
| Tooling & Autofix | Pinned tool images, parsers, Semgrep/taint, polyglot SAST, gated autofix | `aegis/tool_manifests.py`, `aegis/tool_parsers.py`, `aegis/static_analysis.py` and `aegis/taint_analysis.py` (only after Wave 1 handoff via orchestrator), `aegis/coverage.py`, `aegis/remediation.py`, `aegis/specialists.py`, `deploy/docker/tools/**`, `deploy/docker-compose.yml` (tool services), tests `test_{tool_manifests,tool_parsers,static_analysis,remediation,behavioral_regression,e2e_remediation}.py` | V4-07, V4-11 |
| Planner & Autonomy | Gated LLM planner, protocol verifiers, provider rotation/reflection | `aegis/planner.py`, `aegis/frontier.py`, `aegis/gateway.py`, `aegis/providers.py`, `aegis/specialists.py` (planner hooks), `aegis/supervisor.py`, `aegis/runner.py` (Wave 4 planner hooks), `aegis/cli.py` (planner flags only after handoff from Runtime & Crypto via orchestrator), tests `test_{autonomous_engine,gateway_v2,specialists,supervisor,runner_v2}.py` | V4-09 |
| Control Plane & Operations | Durable tickets/MFA, SSO/SCIM, tenancy, retention, webhooks, HA drills | `controlplane/**`, `migrations/**` (identity/HA), `aegis/outbox.py`, `aegis/evidence.py` (retention hooks), `scripts/{retention_job,rotate_keys}.py`, `docs/OPERATIONS.md`, `tests/test_tenancy_v2.py`, controlplane tests | V4-10 |
| Delivery & Adoption | CLI/SARIF CI, release, Compose, console flows, external validation | `aegis/cli.py` (Wave 5 release flags only after handoff from Runtime & Crypto via orchestrator), `aegis/report.py`, `aegis/api_intake.py`, `aegis/forge.py`, `aegis/retest.py`, `examples/**`, `scripts/{build_release,check_clean_install}.py`, `releases/**`, `docs/{RELEASE,SUPPLY_CHAIN}.md`, `security/**`, `console/**` (Wave 5 handoff) | V4-12 |
| Evaluation | Comparative benchmark runner/schema, signed frozen results | `benchmarks/**`, `releases/benchmarks/**`, `docs/{EVALUATION,BENCHMARKS}.md`, `tests/test_benchmark_schema.py`, `tests/test_benchmark_publish.py` | V4-13 |

### 2a. Cross-wave file handoff (one writer per wave)

| File/glob | Wave 1 writer | Wave 2 writer | Wave 3+ writer |
|---|---|---|---|
| `aegis/proof_harnesses.py`, `aegis/tools_active.py` | Verification Semantics | — | Verification Semantics (sole Wave 3 writer for proof/IDOR/SSRF handlers; Browser & Traffic sends requests via orchestrator) |
| `aegis/static_analysis.py`, `aegis/taint_analysis.py` | Runtime & Crypto (V4-03 scanner hooks) | — | Tooling & Autofix (V4-07/V4-11) only after Wave 1 handoff via orchestrator |
| `aegis/report.py`, `aegis/retest.py` | Verification Semantics (V4-02 verification/retest wording) | — | Delivery & Adoption (V4-12) only after Wave 1 handoff via orchestrator |
| `aegis/remediation.py` | Runtime & Crypto (V4-03 scanner isolation) | — | Tooling & Autofix (V4-07/V4-11) only after Wave 1 handoff via orchestrator |
| `benchmarks/run_benchmark.py`, `benchmarks/cases/local_lab.json` | Verification Semantics (V4-02 honest thresholds) | — | Evaluation (V4-13) only after Wave 1 handoff via orchestrator |
| `aegis/sessions.py` | — | Runtime & Crypto (PTY) | Browser & Traffic (Wave 3 protocol/session hooks via orchestrator) |
| `aegis/runner.py` | Runtime & Crypto (isolation hooks) | — | Planner & Autonomy (planner hooks), Browser & Traffic via orchestrator |
| `aegis/cli.py` | Runtime & Crypto (V4-03 startup preflight) | — | Planner & Autonomy (V4-09 planner flags) / Delivery & Adoption (V4-12 release flags) only via orchestrator handoff |
| `aegis/worker.py` | Runtime & Crypto (V4-03 preflight/scanner hook) | — | Planner & Autonomy (V4-09 planner hooks) via orchestrator handoff |
| `.github/workflows/ci.yml` | Runtime & Crypto (V4-03 `sandbox-adversarial` job only) | Data & Live Verification (V4-04/V4-05 CI evidence work) via orchestrator; keep pinned actions and security checks | Delivery & Adoption (V4-12) via orchestrator |
| `docs/THREAT_MODEL.md` | Truth & Claims (V4-01 claims); Runtime & Crypto sends V4-03 sandbox row changes via orchestrator | Data & Live Verification (evidence ledger) via orchestrator | Delivery & Adoption (V4-12) via orchestrator |
| `deploy/README.md` | Runtime & Crypto (V4-03 security link) | — | Delivery & Adoption (V4-12) via orchestrator |
| `tests/test_truncation_visibility.py` | Truth & Claims (V4-01/V4-02 wording checks) | — | Delivery & Adoption (V4-12) via orchestrator |
| `tests/test_job_fence.py` | — | Data & Live Verification (V4-04 migration/fence tests) | Control Plane & Operations (V4-10) via orchestrator |
| `tests/test_cli_remediation.py`, `tests/test_e2e.py`, `tests/test_e2e_remediation.py` | Verification Semantics (V4-02 contract tests) | — | Tooling & Autofix (V4-07/V4-11) only via orchestrator |
| `aegis/evidence.py` | — | Data & Live Verification | Browser & Traffic (artifact hooks), Control Plane (retention hooks) via orchestrator |
| `aegis/pgstore.py`, `controlplane/**`, `migrations/**` | — | Data & Live Verification (V4-04 migration discovery/CI) | Control Plane & Operations (V4-10 HA/identity) |
| `README.md`, `docs/{EVALUATION,RELEASE,PROVENANCE,UPSTREAM_MAPPING}.md` | Truth & Claims | Data & Live Verification (evidence ledger) | Delivery & Adoption (Wave 5 handoff) |

Orchestrator owns `aegis/models.py`, `docs/ROADMAP_V4.md`, this panel file,
`docs/ARCHITECTURE_V4_ADDENDUM.md`, shared contract docs, review records, final
merge/diff verification and conflict resolution. Orchestrator never merges or
pushes to the protected base branch; work stays on a feature branch and draft PR
per `AGENTS.md` rule 10.

## 3. Fresh critic experts (do not implement the wave they review)

Three independent critics review each wave diff, run commands, and write
records:

- **Security Architecture Critic** — trust boundaries, policy/broker bypass,
  egress/port scope, secrets/redaction, crypto, approvals, sandbox, proof
  semantics, LLM/prompt injection, control-plane auth/RBAC, tenancy.
- **Correctness & Assurance Critic** — evidence chain, lifecycle, proof levels,
  truncation/coverage, remediation/retest, leases/fencing/outbox idempotency,
  limits, exit codes, tests, fake-vs-live honesty.
- **Product & Provenance Critic** — claim vs implementation, pinned upstream
  sources, capability matrix, docs/release consistency, onboarding, console
  usability, deployment/CI evidence, SBOM/provenance.

Each critic writes `docs/reviews/v4-wave-N-round-M-{security,assurance,product}.md`
with:
1. Rating per area (1–10) with one-line reason.
2. Numbered findings: ID, severity (Blocker/High/Medium/Low), file:line or
   command, evidence, why it matters, required fix, acceptance check.
3. Explicit list of what was NOT verified.
4. Final verdict: `NO FURTHER REQUIRED CHANGES` (optional low notes allowed) or
   `CHANGES REQUIRED`.

## 4. Loop and stop rule

1. Orchestrator picks a wave from `docs/ROADMAP_V4.md`. Parallel-wave exception:
   non-overlapping Wave 2 data work (V4-04 migrations/live tests) may start while
   Wave 1 remains open; it does not close Wave 2 until Wave 1 closes and Wave 2
   has its own passing critic round.
2. Implementer experts build only their wave items, in parallel, with disjoint
   files; each runs targeted tests and reports what it ran.
3. Orchestrator runs the wave check (Python unittest suite, targeted tests;
   PostgreSQL tests when `.tools/venv/bin/python` exists; Go tests when Go is
   available; console typecheck/test/build when `node_modules` exists).
4. Fresh critics review and write round-1 records.
5. Fix round: implementers address every Blocker, High and Medium finding;
   record changes in `docs/reviews/v4-wave-N-round-M-fixes.md`.
6. Fresh critics re-review round 2, 3, ... until all three state
   `NO FURTHER REQUIRED CHANGES` or the orchestrator records an explicit cap
   with residual risks. A cap is not production ready for the capped item.
7. Sum up each wave in `docs/reviews/v4-wave-N-loop-summary.md` and update
   status in `docs/ROADMAP_V4.md`.

## 5. Wave status tracker

| Wave | Items | Status | Last review record |
|---|---|---|---|
| 1 | V4-01, V4-02, V4-03 | In progress — round-5 fixes applied: container backends receive an explicit OCI `aegis-seccomp-v1` profile (blocked escape syscalls and denied clone namespace flags); rootless Podman uses cgroup aggregate limits; gVisor uses `--runtime-flag ignore-cgroups` with a guest wrapper capping processes at <=4, splitting `max_memory_mb` across per-process RLIMIT_AS (sum <= `max_memory_mb`), per-process RLIMIT_CPU/NPROC/FSIZE and external wall-clock timeout (Sentry host overhead is outside guest rlimits). CI run `53204128134` on code head `3cf0b041` passed all 12 jobs: Python 1249 tests OK (17 skipped), sandbox preflight 64 tests OK (2 skipped), real rootless Podman 1 test OK (20.354s), real gVisor 1 test OK (12.404s), plus PostgreSQL 101 tests OK, Go, Compose, Kind, images and E2E. Earlier run `53199565577` on `aa3e2e96` passed all 12 jobs: Python 1246 tests OK (17 skipped), Podman 1 test OK (18.775s), gVisor 1 test OK (9.625s). V4-03 CI evidence gate met. Round-5 Security/Assurance/Product critics ran on `f9952df7`; all Medium findings (gVisor aggregate bounds/fork test, stale V4-04/V4-02/branch/limit docs) are fixed in `3cf0b041` and recorded in `docs/reviews/v4-wave-1-round-5-fixes.md`. Waves 2-5 remain incomplete; no production-ready claim. Earlier round-4 fixes remain in place (host interpreter path, readable disposable work copy, container PATH, unique name/cleanup, probe `Seccomp: 2`, ownership rows). Earlier full suite `f0e62634`: 1222 OK (15 skipped); `90ec3763`: 1246 OK (17 skipped) | `docs/reviews/v4-wave-1-round-5-{security,assurance,product}.md`, `docs/reviews/v4-wave-1-round-5-fixes.md`; earlier round-4 records |
| 2 | V4-04, V4-05 | Started in parallel — V4-04 strict versioned migration discovery + fresh-DB test added; CI run `53204128134` passed all 12 `ci.yml` jobs, including PostgreSQL (101 tests OK, fresh-schema versioned-migration test); local VM PG tests remain skipped/unverified locally. G1 closed 2027-01-01: fresh-DB test now covers all `0003` tables, `users.mfa_last_step`, exact versions and idempotent second `PostgresStore` rerun; CI run `53207588696` passed PostgreSQL job on head `bfb17f02` (101 tests OK). G2 closed 2027-01-01: CI run `53209291255` on head `d7aaec57` passed all 12 jobs with `postgres-tests`, `compose-smoke`, `kind-smoke` and `docker-images` artifacts; Security run `53209291302` passed all 4 jobs with `security-secret-scan`, `security-dependency-scan`, `security-image-scan` and `security-fuzz-long` artifacts; links are in `docs/reviews/v4-wave-2-acceptance-gaps.md` and `docs/UPSTREAM_MAPPING.md`. V4-04 remains open for gaps G3 smoke scripts still pinning `0001_init.sql`, G4 Python/Go migration parity, and G5 V4-05 ledger links. V4-05 docs/evidence ledger partially updated; Wave 2 cap remains open | `docs/reviews/v4-wave-2-acceptance-gaps.md` |
| 3 | V4-06, V4-07, V4-08, V4-11 | Not started | — |
| 4 | V4-09, V4-10 | Not started | — |
| 5 | V4-12, V4-13 | Not started | — |

Production readiness and "better than all four references" are not claimed
until all waves close with evidence in `docs/ROADMAP_V4.md` §5 and `V4-13`
comparative results exist.
