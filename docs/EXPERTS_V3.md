# Cerebrus — AEGIS V3 Expert Panel and Review Loop

Date: 2026-12-31. This file sets up the domain experts for `docs/ROADMAP_V3.md`
and extends `docs/review-process.md` (same rules: cite files/lines or commands,
separate proven defects from unverified states, never weaken trusted checks/tests,
label anything not run here as unverified).

## 1. Why a fresh panel

Both 2026-12-31 ZIP reviews agree that the trust spine is strong and that discovery,
browser/traffic tooling, autonomy, operations and external evidence remain weak.
The v2 panel (`docs/EXPERTS_V2.md`) closed Waves 1–4. V3 uses new domain owners and
fresh critics who did not write the code they review; the critics use the same lens
as the ZIP reviews: security architecture, correctness/assurance, and
product/provenance.

## 2. Implementer experts (domain owners)

Ownership is **wave-specific and one-writer-per-file**. Each expert is the exclusive
writer of the files in its row only during the wave(s) named. If another item in
the same wave needs a change in a file owned by another expert, that expert sends
an interface request and the file owner (or orchestrator) applies it; no two
experts write the same file in one wave. Files owned across different waves use
the explicit handoff table in §2a. Shared files (`aegis/models.py`, `AGENTS.md`,
`docs/ROADMAP_V3.md`, `docs/EXPERTS_V3.md`, `docs/ARCHITECTURE_V3_ADDENDUM.md`,
`docs/reviews/*`) stay with the orchestrator unless a row names them for a wave.
Changes that touch `aegis/models.py` require a deliberate contract change
documented in the addendum/`docs/ARCHITECTURE_V1.md` with an ADR. The path lists
below are ownership scopes, not permission to edit files outside the active
wave item; a file assigned to one wave is read-only for experts in that wave.

| Expert | Domain | Owns | V3 items |
|---|---|---|---|
| Proof Integrity | Proof levels, oracle contracts, trusted proof checks | `aegis/proof_harnesses.py`, `aegis/proof.py`, `aegis/findings.py` (proof section), `tests/test_proof*.py`, `tests/test_findings.py` | V3-01 |
| Verification & Truth | CI/live verification, capability matrix, claims | `.github/workflows/**`, `scripts/{compose_smoke,kind_smoke,pg_smoke,full_stack_smoke,live_adapter_smoke}.py`, `README.md`, `docs/{RELEASE,EVALUATION,UPSTREAM_MAPPING,PROVENANCE}.md`, `docs/pinned-sources.lock` | V3-02 |
| Runtime & Crypto | Native crypto defaults, sandbox/seccomp/rootless, parser isolation | `aegis/crypto.py`, `aegis/sandbox.py`, `aegis/tools.py` (isolation hooks), `aegis/runner.py` (isolation hooks), `deploy/docker/{worker,controlplane}.Dockerfile`, `deploy/k8s/**`, `tests/test_crypto*.py`, `tests/test_sandbox.py` | V3-03 |
| Browser & Traffic | TLS MITM proxy, Playwright driver, authenticated sessions/takeover; exclusive Wave 2 writer for `sessions.py`/`policy.py` | `aegis/proxy.py`, `aegis/sessions.py` (all session work, including the session part of V3-06), `aegis/egress.py`, `aegis/policy.py` (Wave 2 only), `deploy/docker/{proxy,browser}/**`, `deploy/tls/**`, `console/**`, `tests/test_proxy.py`, `tests/test_browser.py`, `tests/test_sessions.py`, `tests/e2e/**` | V3-04 (Wave 2); session part of V3-06 (Wave 2) |
| Tooling & Autofix | Pinned tool images, parsers, Semgrep/taint, gated autofix | `aegis/tool_manifests.py`, `aegis/static_analysis.py`, `aegis/coverage.py`, `aegis/remediation.py`, `aegis/specialists.py`, `deploy/docker/tools/**`, `tests/test_tool_manifests.py`, `tests/test_static_analysis.py`, `tests/test_remediation.py`, `tests/test_behavioral_regression.py` | V3-05 |
| Sessions & Proof Coverage | Reversible proof classes, proof-class fixtures, coverage hooks requests | `aegis/proof_harnesses.py` (Wave 2 handoff from V3-01), `aegis/tools_active.py`, `labs/vulnerable_app/**`, new proof-class tests. Session/PTY work and `tests/test_sessions.py` are owned by Browser & Traffic in Wave 2; `aegis/runner.py` coverage hooks are a read-only request to the Wave 2 Runtime & Crypto owner | V3-06 (Wave 2; proof classes/fixtures) |
| Planner & Assurance | Transactional audit/frontier, cross-process claims, model-proposed planner; exclusive Wave 1 writer for `runner.py` audit-manifest hooks | `aegis/planner.py`, `aegis/frontier.py`, `aegis/store.py`, `aegis/pgstore.py`, `aegis/outbox.py`, `aegis/gateway.py`, `aegis/providers.py`, `aegis/supervisor.py`, `aegis/worker.py` (planner hooks), `aegis/runner.py` (Wave 1 and Wave 3 only), tests `test_planner.py`, `test_frontier.py`, `test_store.py`, `test_pgstore.py`, `test_outbox.py`, `test_autonomous_engine.py`, `test_gateway_v2.py`, `test_supervisor.py`, `test_audit_frontier.py` | V3-07 (Wave 1), V3-08 (Wave 3) |
| Control Plane & Operations | Shared tickets/MFA, SSO/SCIM, tenancy, retention, webhooks, HA drills | `controlplane/**`, `migrations/**`, `aegis/evidence.py` (retention hooks), `scripts/{retention_job,rotate_keys}.py`, `docs/OPERATIONS.md`, tests `test_tenancy_v2.py`, controlplane tests | V3-09 |
| Delivery & Adoption | Diff-scoped CI/SARIF, draft remediation loop, release evidence, external validation | `aegis/cli.py`, `aegis/report.py`, `aegis/api_intake.py`, `aegis/forge.py`, `aegis/retest.py`, `examples/**`, `docs/{RELEASE,SUPPLY_CHAIN,PROVENANCE}.md`, `scripts/{build_release,check_clean_install}.py`, `releases/**`, `security/**` | V3-10, V3-11 |
| Evaluation | Comparative benchmark runner, schema, signed frozen results | `benchmarks/**`, `releases/benchmarks/**`, `docs/{EVALUATION,BENCHMARKS}.md`, `tests/test_benchmark_schema.py`, `tests/test_benchmark_publish.py` | V3-12 |

### 2a. Cross-wave file handoff (one writer per wave)

| File/glob | Wave 1 writer | Wave 2 writer | Wave 3/4 writer |
|---|---|---|---|
| `aegis/proof_harnesses.py` | Proof Integrity (V3-01) | Sessions & Proof Coverage (V3-06) | — |
| `aegis/runner.py` | Planner & Assurance (V3-07 audit manifest) | Runtime & Crypto (V3-03 isolation hooks) | Planner & Assurance (V3-08, Wave 3) |
| `aegis/sessions.py`, `aegis/policy.py` | Orchestrator only if required | Browser & Traffic (exclusive; includes V3-06 session changes) | Browser & Traffic for new policy only via orchestrator |
| `aegis/proof.py`, `aegis/findings.py` | Proof Integrity (V3-01) | Sessions & Proof Coverage via orchestrator request only | — |
| `docs/{RELEASE,SUPPLY_CHAIN,PROVENANCE}.md` | Verification & Truth (V3-02) | — | Delivery & Adoption (Wave 4) |
| `docs/{EVALUATION,BENCHMARKS}.md` | Verification & Truth (V3-02) | — | Evaluation (V3-12, Wave 4) |

Orchestrator owns `aegis/models.py`, `docs/ROADMAP_V3.md`, this panel file,
`docs/ARCHITECTURE_V3_ADDENDUM.md`, shared contract docs, review records, final
merge/diff verification and conflict resolution. Orchestrator never merges or
pushes to the protected base branch; work stays on a feature branch and draft PR
per `AGENTS.md` rule 10.

## 3. Fresh critic experts (do not implement the wave they review)

Three independent critics review each wave diff, run commands, and write records:

- **Security Architecture Critic** — trust boundaries, policy/broker bypass, egress
  and port scope, secrets/redaction, crypto, approvals, sandbox, proof semantics,
  LLM/prompt injection, control-plane auth/RBAC, tenancy.
- **Correctness & Assurance Critic** — evidence chain, lifecycle, proof levels,
  truncation/coverage, remediation/retest, leases/fencing/outbox idempotency, limits,
  exit codes, tests, fake-vs-live honesty.
- **Product & Provenance Critic** — claim vs implementation, pinned upstream sources,
  capability matrix, docs/release consistency, onboarding, console usability,
  deployment/CI evidence, SBOM/provenance.

Each critic writes `docs/reviews/v3-wave-N-round-M-{security,assurance,product}.md`
with:
1. Rating per area (1–10) with one-line reason.
2. Numbered findings: ID, severity (Blocker/High/Medium/Low), file:line or command,
   evidence, why it matters, required fix, acceptance check.
3. Explicit list of what was NOT verified.
4. Final verdict: `NO FURTHER REQUIRED CHANGES` (optional low notes allowed) or
   `CHANGES REQUIRED`.

## 4. Loop and stop rule

1. Orchestrator picks a wave from `docs/ROADMAP_V3.md`.
2. Implementer experts build only their wave items, in parallel, with disjoint
   files; each runs targeted tests and reports what it ran.
3. Orchestrator runs the wave check (Python unittest suite, targeted tests; PostgreSQL
   tests when `.tools/venv/bin/python` exists; Go tests when Go is available; console
   typecheck/test/build when `node_modules` exists).
4. Fresh critics review and write round-1 records.
5. Fix round: implementers address every Blocker, High and Medium finding; record
   changes in `docs/reviews/v3-wave-N-round-M-fixes.md`.
6. Fresh critics re-review round 2, 3, ... until all three state
   `NO FURTHER REQUIRED CHANGES` or the orchestrator records an explicit cap with
   residual risks. A cap is not production ready for the capped item.
7. Sum up each wave in `docs/reviews/v3-wave-N-loop-summary.md` and update status in
   `docs/ROADMAP_V3.md`.

## 5. Wave status tracker

| Wave | Items | Status | Last review record |
|---|---|---|---|
| 1 | V3-01, V3-02, V3-07 | Round-3 fixes pushed as content-identical head `f57f59a4` (tree of `9e82b147`); CI 53026607773 / Security 53026607802 passed; round-3 product verdict `NO FURTHER REQUIRED CHANGES`, security/assurance findings fixed; round-4 fresh critics not run (V3-01 partial/capped; GitHub description human action open) | `docs/reviews/v3-wave-1-round-3-{security,assurance,product}.md`, `docs/reviews/v3-wave-1-round-3-fixes.md` |
| 2 | V3-03, V3-04, V3-05, V3-06 | In progress — partial slices; verified Wave 2 code tree `ae8faad1` (local `b4b80d18`) pushed on draft PR #8 as head `1f3d3b64` over `9e82b147`; CI 53143927342 (11 jobs) and Security 53143927358 (4 jobs) passed; earlier head `429d044e` passed CI 53142113525/Security 53142113545; earlier head `22186a82` passed CI 53135901640/Security 53135901648; images pin `cryptography==51.0.1`. Commits after `1f3d3b64` are docs-only and do not change Wave 2 code files; verified code snapshot is tree `ae8faad1` at head `1f3d3b64`. Current head and run IDs are in GitHub branch history. Round-1 and round-2 critics all returned `CHANGES REQUIRED`; High/Medium fixed (`0276f1c9`). Round-3 Security and Correctness & Assurance `NO FURTHER REQUIRED CHANGES`; Product `CHANGES REQUIRED` (PR2R3-1 fixed in `e53ea7e2`). Round-4 Security and Correctness & Assurance `NO FURTHER REQUIRED CHANGES`; Product `CHANGES REQUIRED` (PR2R4-1 fixed and pushed as head `1f3d3b64`). Round-5 Product `CHANGES REQUIRED` (PR2R5-1 provenance wording updated in a docs-only commit after `1f3d3b64`); fresh Product check pending; wave not closed | `docs/reviews/v3-wave-2-round-5-product.md`, `docs/reviews/v3-wave-2-round-5-fixes.md` |
| 3 | V3-08, V3-09 | Not started | — |
| 4 | V3-10, V3-11, V3-12 | Not started | — |

Production readiness and "better than all four references" are not claimed until
all waves close with evidence in `docs/ROADMAP_V3.md` §5.
