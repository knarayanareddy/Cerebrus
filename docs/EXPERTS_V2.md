# AEGIS v2 — Expert panel and review loop

Date: 2026-12-29. This file sets up the domain experts for the v2 roadmap
(`docs/ROADMAP_V2.md`). It extends `docs/review-process.md`; the same rules apply:
cite files/lines or a command, separate proven defects from unverified states, do not
weaken trusted checks or tests, label anything not run here as unverified.

## 1. Why a panel

Both review ZIPs agree that v1.0 is good at policy and evidence and weak at the
engine, tools, and field evidence. v2 therefore needs experts who own separate parts
of the system, plus fresh reviewers who did not write the code. The reviewers use the
same lens as the two ZIPs: security architecture, correctness and assurance, and
product/provenance.

## 2. Implementer experts (domain owners)

Each expert owns only the files in its row. Shared files (`aegis/models.py`, docs
contract, `README.md`, `docs/reviews/*`) stay with the orchestrator unless a row
names them.

| Expert | Domain | Owns | Roadmap items |
|---|---|---|---|
| Truth & Positioning | Claims, provenance, capability matrix | `README.md` (top sections), `docs/PRODUCT_CHARTER.md`, `docs/UPSTREAM_MAPPING.md`, `docs/PROVENANCE.md`, `docs/pinned-sources.lock` | V2-01 |
| Evaluation | Benchmark contract, harness, result schema | `docs/EVALUATION.md`, `benchmarks/**`, `tests/test_benchmark_schema.py` | V2-02, V2-12 |
| Data & Queue | PostgreSQL, fencing, outbox, idempotency, worker | `migrations/**`, `aegis/pgstore.py`, `aegis/worker.py`, `aegis/outbox.py`, `aegis/forge.py` | V2-03, V2-15 |
| Crypto & Isolation | Native crypto, seccomp/container runner, scope, egress | `aegis/crypto.py`, `aegis/evidence.py`, `aegis/sandbox.py`, `aegis/scope.py`, `aegis/policy.py`, `aegis/egress.py` | V2-04, V2-13 (crypto/evidence part) |
| Coverage & Scale | Truncation accounting, reports, exit codes | `aegis/tools.py`, `aegis/agents.py`, `aegis/runner.py`, `aegis/coverage.py`, `aegis/report.py`, `aegis/cli.py`, `aegis/remediation.py` | V2-05 |
| Delivery & Release | CI, Compose/Kind, Playwright E2E, releases | `.github/workflows/**`, `deploy/**`, `console/**`, `scripts/**`, `tests/e2e/**`, `docs/RELEASE.md` | V2-06, V2-14 (CI part), V2-15 (release drills) |
| Planner Runtime | Goals/intents/facts, planner, workers, specialists | new `aegis/planner.py`, new `aegis/frontier.py`, `aegis/runner.py`, `aegis/agents.py`, `aegis/specialists.py`, `aegis/supervisor.py`, `aegis/worker.py` | V2-07, V2-08 |
| Reasoning & Memory | Embeddings, summarization, memory, graph | `aegis/memory.py`, `aegis/gateway.py`, `aegis/providers.py`, `aegis/graph.py` | V2-09 |
| Active Tooling | Recording proxy, browser driver, PTY sessions, tool manifests | `aegis/sessions.py`, `aegis/tools_active.py`, `aegis/tools.py`, `aegis/policy.py`, `deploy/docker/**`, new manifests | V2-10 |
| Proof & Fix | Proof plugins, behavioral tests, remediation, retest, forge | `aegis/proof.py`, `aegis/tools_active.py`, `aegis/remediation.py`, `aegis/forge.py`, `aegis/retest.py`, `aegis/findings.py` | V2-11 |
| Control Plane & Identity | Go API, auth, RBAC, SSE tickets, metrics, tenancy | `controlplane/**`, `schemas/openapi.yaml`, `console/**` (identity screens only) | V2-13 |
| Adversarial QA | Fuzzing, race, compatibility, coverage, supply chain | `tests/**` (new files only), `fuzz/**`, `controlplane/**` test files, `.github/workflows/**` test jobs | V2-14 |

## 3. Fresh critic experts (do not implement the wave they review)

Three independent reviewers read the wave's diff, run commands, and write records:

- **Security Architecture Critic** — trust boundaries, policy bypass, egress and port
  scope, secrets, crypto, approvals, sandbox, proof, LLM/data policy, prompt
  injection, MCP/skills, control-plane auth/RBAC, multi-tenancy.
- **Correctness & Assurance Critic** — evidence chain, lifecycle, proof levels,
  coverage and truncation, remediation/retest, job leases, fencing, outbox,
  idempotency, limits, exit codes, test quality, fake-vs-live honesty.
- **Product & Provenance Critic** — claim vs implementation, pinned upstream sources,
  capability matrix accuracy, docs/release consistency, developer onboarding, console
  usability, deployment docs, CI, SBOM/release artifacts.

Each critic uses the same output shape as the ZIP reviews:
1. Rating per area (1–10) with one-line reason.
2. Numbered findings: ID, severity (Blocker/High/Medium/Low), file:line or command,
   evidence, why it matters, required fix, acceptance check.
3. Explicit list of what was NOT verified.
4. Final verdict: either `NO FURTHER REQUIRED CHANGES` (optional low notes allowed)
   or `CHANGES REQUIRED`.

## 4. Loop and records

1. Orchestrator picks a wave from `docs/ROADMAP_V2.md`.
2. Implementer experts build only their wave items, in parallel, with disjoint files.
   Each runs its own targeted tests and reports what it ran.
3. Orchestrator runs the full check: Python unittest suite, PostgreSQL tests when
   `.tools/venv/bin/python` exists, Go tests when `.tools/go/bin/go` exists, console
   typecheck/test/build when `node_modules` exists.
4. Fresh critics review the wave and write
   `docs/reviews/v2-wave-N-round-M-{security,assurance,product}.md`.
5. Fix round: implementers (or fresh fix experts) address every Blocker, High, and
   Medium finding; the orchestrator writes `docs/reviews/v2-wave-N-round-M-fixes.md`.
6. Re-review with the same three critic roles (fresh agents, not the fixers).
7. Stop rule: all three critics state `NO FURTHER REQUIRED CHANGES`, or the
   orchestrator records a documented cap with residual risks. A cap must be explicit:
   it is not "production ready" for the capped item.
8. Update the wave status table in `docs/ROADMAP_V2.md` and the release notes.

## 5. Wave status tracker

| Wave | Items | Status | Last review record |
|---|---|---|---|
| 1 | V2-01, V2-02, V2-05 | **Closed** at round 3: all three critics `NO FURTHER REQUIRED CHANGES` (optional low notes only) | `v2-wave-1-round-3-{security,assurance,product}.md` |
| 2 | V2-03, V2-04, V2-06 | **Closed** at round 4: all three critics `NO FURTHER REQUIRED CHANGES`; V2-06 capped (Docker/Compose/kind/Playwright/GitHub Actions/drills unverified here) | `v2-wave-2-round-4-{security,assurance,product}.md` |
| 3 | V2-07, V2-08, V2-09, V2-10 | **Closed** at round 3: all three critics `NO FURTHER REQUIRED CHANGES`; caps recorded (Docker/PostgreSQL/pgvector/live providers/real browser/external tools/CI unverified here; forward proxy not MITM; no PTY/tmux/operator take-over; in-band reflected canary; memory benchmark not run) | `v2-wave-3-round-3-{security,assurance,product}.md`, `v2-wave-3-loop-summary.md` |
| 4 | V2-11, V2-12, V2-13, V2-14, V2-15 | **Closed** at round 3: all three critics `NO FURTHER REQUIRED CHANGES`; caps recorded: contract `docs/ARCHITECTURE_V4.md`; caps recorded in `docs/ROADMAP_V2.md`, `docs/OPERATIONS.md`, `docs/SUPPLY_CHAIN.md`, `docs/DRILLS.md`, `docs/BENCHMARKS.md` (reference baselines/XBOW, CI, Docker/K8s, live PostgreSQL/GitHub, real-host drills unverified here; OIDC/SAML not implemented) | `v2-wave-4-round-3-{security,assurance,product}.md`, `v2-wave-4-loop-summary.md` |

## 6. Honesty rule for the program

Two reviews say Cerebrus is not yet comparable to Decepticon, PentAGI, ARTEX, or
Strix in autonomous capability. That stays true until V2-02, V2-08, V2-10, V2-11, and
V2-12 pass with published evidence. No status line, README sentence, or release note
may say "production ready" or "better than all four" for an item whose acceptance
checks did not run here or in CI.
