# Cerebrus — AEGIS v1.0

**Evidence-first authorized assessment platform.** v1.0 extends the v0.1 core with a constrained fix-and-retest loop, an OS sandbox, R2/R3 lab validation, a Go/PostgreSQL control plane, and a React console. It is inspired by patterns from Decepticon, PentAGI, ARTEX and Strix. It is **not** a drop-in replacement for them, is **not** production ready, and does **not** claim to be better than all four. Pinned baselines and the capability matrix are in [docs/UPSTREAM_MAPPING.md](docs/UPSTREAM_MAPPING.md).

v2 work is in progress: Wave 1 (truth/pins, evaluation contract, truncation visibility) is closed; Wave 2 (job fencing and idempotent side effects, crypto/sandbox/port-scope hardening, release and CI engineering) is closed at critic round 4 with recorded caps (Docker/Compose/kind/Playwright/GitHub Actions, live PostgreSQL fencing and native-crypto parity are verified in GitHub Actions CI; they were not run in the local development VM); Wave 3 (V2-07..V2-10: durable goals/facts/frontier, optional autonomous engine, versioned semantic memory, recording egress proxy, browser driver manifest, manifest tools, API intake, reversible investigation/reproduction harnesses) is closed at Wave 3 critic round 3 with recorded caps (see [docs/reviews/v2-wave-3-loop-summary.md](docs/reviews/v2-wave-3-loop-summary.md)). Wave 4 (V2-11..V2-15: proof plugin contracts and AST rules, frozen local evaluation result publishing, SSE tickets/metrics protection/TOTP MFA/data controls, fuzz/supply-chain/upgrade checks, local chaos/scale drills) is closed at Wave 4 critic round 3 with all three fresh critics returning `NO FURTHER REQUIRED CHANGES` and explicit caps recorded in [docs/ARCHITECTURE_V4.md](docs/ARCHITECTURE_V4.md), [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md), [docs/DRILLS.md](docs/DRILLS.md) and [docs/BENCHMARKS.md](docs/BENCHMARKS.md); the critic loop record is in [docs/reviews/v2-wave-4-loop-summary.md](docs/reviews/v2-wave-4-loop-summary.md). Verification record (2026-12-31, base `b0c8565`): GitHub Actions CI run [52787951375](https://github.com/knarayanareddy/Cerebrus/actions/runs/52787951375) passed all 11 jobs (Python, PostgreSQL, Go, race, coverage, fuzz, console, Docker images, Compose smoke, Kind smoke, Playwright E2E); Security runs [52787951753](https://github.com/knarayanareddy/Cerebrus/actions/runs/52787951753) and [52955145272](https://github.com/knarayanareddy/Cerebrus/actions/runs/52955145272) passed; scheduled live-adapter run [52950928832](https://github.com/knarayanareddy/Cerebrus/actions/runs/52950928832) was green but skipped live checks because no secrets were configured; the release workflow has no runs yet and local Docker/kind/Playwright/live LLM/GitHub/Neo4j remain unverified here. See [docs/ROADMAP_V2.md](docs/ROADMAP_V2.md), [docs/ROADMAP_V3.md](docs/ROADMAP_V3.md), [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md), and [docs/adr/0014-planner-state-models.md](docs/adr/0014-planner-state-models.md).

> Use only on systems you own or have explicit written authorization to assess. Built for local labs and loopback targets. Do not point it at third-party systems.

## What this is (three layers, kept separate)

**(a) Default deterministic scanner — runs today, no LLM.** Signed scope (RoE) with **Ed25519** (default for new keys) or HMAC-SHA256, deterministic admission gate, and signed single-use approvals. A fixed four-role sequence (`recon`, `code_audit`, `web_test`, `verify`) runs R0/R1 tools (`source.list`, `source.read`, `code.scan` with nine regex rules plus four AST-class rules (`AEGIS-AST-*`), passive `http.observe` with GET/HEAD), R2 `http.active_probe` and sandbox terminal/Python sessions, and R3 `proof.lab_demo` in an **OS namespace sandbox**. It includes a finding lifecycle, reports (SARIF, JSON, Markdown), constrained deterministic remediation for four rules, and a clean-retest loop with `FIX_READY` → `RETEST_REQUIRED` → `FIXED`. `IMPACT_DEMONSTRATED` is produced only by the explicit two-action R3 lab proof with two signed strong approvals, for the pinned lab fixture only. Scope is host/CIDR/repo by default; optional signed-RoE entries add port, protocol (http/https) and HTTP-method allow/deny lists, and those entries fail closed when malformed. HTTP method is checked in policy and again in the egress guard for each request and redirect.

**(b) Optional adapters — present, not on the default scan path.** LLM gateway and untrusted specialists (`plan --llm`, `triage --llm`; OpenAI-compatible, Anthropic, Ollama; tested against loopback fakes, no live provider tested here), advisory memory (`aegis memory add/search`; SQLite or optional pgvector; versioned embeddings with hashed 64-dim offline fallback and optional OpenAI/Ollama embedding providers through injected HTTP openers; mixed embedding versions fail closed), graph export and optional Neo4j sync (fake-tested), `browser.session` (needs an external `BROWSER_DRIVER`; a draft container manifest exists under `deploy/docker/browser/` but is unbuilt and unverified here, so without a configured driver it returns `BROWSER_UNAVAILABLE`), the **Go control plane** with **PostgreSQL 16 + pgvector**, REST/SSE, read-only GraphQL, job queue and Python worker with monotonic fence tokens and idempotent side-effect/outbox records, the **React console**, **MCP** server/client adapters, signed **skill packs**, **SARIF baseline suppression**, **watch mode**, **multi-user auth/RBAC**, opt-in **evidence encryption at rest** (versioned `AEGIS2` label, legacy `AEGIS1` read, CLI `evidence rekey`/`--previous-key`), **CLI pause/cancel**, opt-in **native `cryptography` backend** (lazy import; pure-Python fallback), library-only opt-in **seccomp-bpf profile and rootless podman/gVisor sandbox runner** (both fail closed when requested but unavailable; not enabled by the default CLI scan; the V3 Wave 2 worker image sets `AEGIS_SANDBOX_MODE=production`, which forces the seccomp profile and forbids the insecure fallback, but that image is unbuilt in the local VM), and OTLP telemetry export. Docker/Compose/Kubernetes manifests and the Compose/kind/Playwright CI jobs are checked statically in the local VM; GitHub Actions CI run 52787951375 on `b0c8565` passed Docker image builds, Compose smoke, Kind smoke, Playwright E2E and PostgreSQL tests. The release workflow has no runs yet, and live provider/GitHub/Neo4j checks are opt-in and were skipped without secrets (run 52950928832).

**V3 Wave 1 (2026-12-31, in progress):** proof harness contract `aegis-proof-v2` caps `xss_canary`/`reflected_canary`/`sql_canary` at `REPRODUCED` and `auth_diff` at `CORROBORATED`; all four are non-impact-capable and `proof.harness` impact claims fail closed. The two-identity IDOR impact oracle is implemented in V3 Wave 2 (`idor_two_account`, see below); the class-specific browser-execution impact oracle remains deferred to V3-04. Durable append-only audit-gap markers, fail-closed frontier store capability checks and manifest `audit_degraded` fields are implemented; see [docs/ARCHITECTURE_V3_ADDENDUM.md](docs/ARCHITECTURE_V3_ADDENDUM.md). Base-commit `b0c8565` CI evidence is below; current draft-PR implementation head `fb31356` passed CI [53009034862](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034862) (all 11 jobs including PostgreSQL, Docker, Compose, Kind, Playwright E2E) and Security [53009034779](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034779); see `docs/reviews/v3-wave-1-ci-verification.md`. The GitHub repository description still needs a human maintainer update (see `docs/ROADMAP_V3.md` V3-02).

**V3 Wave 2 (2027-01-01, partial/capped):** production runtime modes fail closed (`AEGIS_REQUIRE_NATIVE_CRYPTO=1` and `AEGIS_SANDBOX_MODE=production`); the loopback proxy adds `CONNECT` TLS MITM with an ephemeral CA (needs native `cryptography`; `AEGIS_PROXY_CONNECT_MODE=refuse` disables it); persistent shell state keeps redacted allowlisted env and cwd (not a PTY daemon); versioned fail-closed parsers and stdlib taint rules are added; `idor_two_account` and `ssrf_callback` are loopback-only impact oracles on the pinned lab fixture with measured fixture-hash, non-privileged-principal, same-origin/path and trusted-layer binding. Round-1 and round-2 Security, Correctness & Assurance and Product critics all returned `CHANGES REQUIRED`; their High/Medium findings are fixed. Round-3 Security and Correctness & Assurance returned `NO FURTHER REQUIRED CHANGES` and Product returned `CHANGES REQUIRED` (PR2R3-1 fixed). Round-4 Security and Correctness & Assurance returned `NO FURTHER REQUIRED CHANGES` and Product returned `CHANGES REQUIRED` (PR2R4-1 provenance fix was pushed as head `1f3d3b64`, tree `ae8faad1`, local `b4b80d18`). Verified Wave 2 code tree `ae8faad1` (local `b4b80d18`, pushed as head `1f3d3b64`) passed CI run `53143927342` (all 11 jobs) and Security run `53143927358` (4 jobs); earlier head `429d044e` passed CI run `53142113525`/Security run `53142113545`; earlier head `22186a82` passed CI run `53135901640`/Security run `53135901648`, and intermediate head `08aa0aeb` failed the Trivy image scan until `cryptography` was pinned to `51.0.1` in the worker and proxy images. Commits after `1f3d3b64` are documentation/provenance-only: they change only docs files, not Wave 2 code files. The verified Wave 2 code snapshot is tree `ae8faad1` at head `1f3d3b64`. To find the branch's current head and the CI/Security runs on it, use `git ls-remote origin refs/heads/freebuff/production-roadmap` and the branch's GitHub Actions history. Round-5 Product returned `CHANGES REQUIRED` (PR2R5-1 provenance wording, updated in a documentation-only commit after `1f3d3b64`). The full local Python suite on fixed `0276f1c9` ran 1203 tests OK (15 skipped); the pre-fix tree `68bf7b7d` ran 1196 tests OK (15 skipped). Docker/K8s image execution, native crypto/TLS paths, real tool binaries, browser driver and positive TLS MITM were not verified in the local VM. Wave 2 stays PARTIAL and is not closed until a fresh Product critic returns `NO FURTHER REQUIRED CHANGES`. Not production ready. See `docs/ROADMAP_V3.md` §5.

**Wave 3 additions (library/worker path, opt-in; not on the default deterministic scan).** `aegis/planner.py` and `aegis/frontier.py` add durable goals, immutable facts with evidence lineage, and a store-backed frontier with leases, fencing and idempotent execution records; cross-process claims are fail-closed unless the store advertises transactional `atomic_change` (see [docs/ARCHITECTURE_V3_ADDENDUM.md](docs/ARCHITECTURE_V3_ADDENDUM.md)); `run_scan(..., engine="autonomous")` runs the optional autonomous mode while the default stays deterministic with the v1 manifest shape. `aegis/memory.py`/`aegis/providers.py` add versioned embeddings, explicit reindex and tenant-scoped invalidation; `aegis/gateway.py` adds advisory `ChainAST` summarization; `aegis/graph.py` adds anchors and worker trace search. `aegis/proxy.py` is a loopback-only recording forward proxy that enforces egress on every request and redirect, pins resolved IPs and writes redacted receipts; V3 Wave 2 adds `CONNECT` TLS MITM with an ephemeral CA that requires native `cryptography` and fails closed without it (`AEGIS_PROXY_CONNECT_MODE=refuse` disables MITM; the positive TLS handshake was not run in this VM). `aegis/tool_manifests.py` wraps pinned Nuclei, sqlmap, Semgrep and nmap with strict argv and runtime version checks; `aegis/api_intake.py` parses JSON OpenAPI/Swagger/Postman specs; `aegis/proof_harnesses.py` adds reversible reproduction/corroboration probes (auth-diff/IDOR, SQL/XSS/reflected canary including in-band `reflected_canary`, not an out-of-band callback); under `aegis-proof-v2` all four are non-impact-capable; V3 Wave 2 adds two loopback-restricted impact-capable harnesses (`idor_two_account` with same-origin object and non-privileged-principal binding and `ssrf_callback` with a zero-baseline callback ledger and exact lab paths) that also require the measured pinned lab fixture hash, two distinct proof actions and actors, and two strong approvals (`proof.lab_demo` remains the other impact path). The browser-execution impact oracle is not built. A draft browser driver container manifest exists under `deploy/docker/browser/`.

**Wave 4 additions (V2-11..V2-15, opt-in/tooling and honest caps).** `aegis/static_analysis.py` adds AST-class rules (`AEGIS-AST-*`) alongside the regex rules; `aegis/proof_harnesses.py` declares per-class plugin contracts (preconditions, control, impact, cleanup, artifact hashes); under V3 `aegis-proof-v2` caps the four weak harnesses at `REPRODUCED`/`CORROBORATED` with `impact_capable=False`, and `record_proof()` rejects their impact claims while keeping all trusted checks; remediation runs generated regression tests on the unpatched tree first and refuses `FIX_READY` if they pass too early. `benchmarks/publish_result.py` validates and freezes checksummed result JSON; one local smoke result is published under `releases/benchmarks/` (not comparative). The Go control plane issues single-use short-lived SSE stream tickets (the console never puts tokens in URLs) and protects `/metrics`; local accounts support stdlib TOTP MFA; retention/key-rotation scripts and operator guides are in `scripts/retention_job.py`, `scripts/rotate_keys.py` and `docs/OPERATIONS.md`. `fuzz/` has bounded fuzz targets/corpora; `.github/workflows/security.yml` adds race/coverage/fuzz/dependency/secret/image jobs; compatibility fixtures verify v1 signed bundles/state; `scripts/chaos_drill.py` and `scripts/scale_benchmark.py` record local SQLite results in `docs/DRILLS.md` and `docs/BENCHMARKS.md`.

**Roadmap — not built or capped after Wave 4.** General dynamic proof beyond the lab and harness classes, reference-project/XBOW comparative results, OIDC/SAML federation, multi-replica shared SSE-ticket/MFA-challenge store, live provider/GitHub/Neo4j checks, verified non-CI release drills and release-workflow run, a browser-execution impact oracle, a real PTY/tmux daemon (persistent shell state only), a live operator take-over UI, and positive TLS MITM verification in this VM. See [docs/ROADMAP_V2.md](docs/ROADMAP_V2.md), [docs/ROADMAP_V3.md](docs/ROADMAP_V3.md), [docs/EXPERTS_V2.md](docs/EXPERTS_V2.md) and [docs/EXPERTS_V3.md](docs/EXPERTS_V3.md).

**What Cerebrus does not do.** It does not run autonomous LLM attack loops by default. It has no working shipped browser driver (only an unbuilt, unverified container manifest; the default scan fails closed with `BROWSER_UNAVAILABLE` without an external `BROWSER_DRIVER`), no browser-execution impact oracle, no PTY/tmux daemon and no live operator take-over UI (the loopback proxy has a partial `CONNECT` TLS MITM path that fails closed without native `cryptography`), and no general dynamic proof beyond the lab and the loopback harness classes. It does not run persistence, C2, lateral movement, credential dumping, destructive actions, or real-data exfiltration; those stay rejected by [docs/PRODUCT_CHARTER.md](docs/PRODUCT_CHARTER.md).

v1.0 is the v0.1 core plus the v1.0 extension described in [docs/ARCHITECTURE_V1.md](docs/ARCHITECTURE_V1.md).

## Verification status (read this first)

Tested locally on 2026-12-31 (macOS/Darwin arm64, no Docker daemon, no Kubernetes cluster, no live provider keys, no configured browser driver, no Neo4j server, no PostgreSQL server or `cryptography` package). GitHub Actions verification on main `b0c8565` is recorded above as base-only: CI run 52787951375 passed all 11 jobs, Security runs 52787951753/52955145272 passed, and the scheduled live-adapter run 52950928832 skipped live checks because no secrets were configured. The V3 Wave 1 implementation head `fb31356` (draft PR #8) also passed CI run 53009034862 and Security run 53009034779; round-3 fixes (tree of local `9e82b147`, pushed as `f57f59a4`) passed CI run 53026607773 and Security run 53026607802. V3 Wave 2 was tested locally on the pre-fix tree (full Python suite 1196 tests OK, 15 skipped) and on fixed `0276f1c9` (full Python suite 1203 tests OK, 15 skipped), and in GitHub Actions on verified Wave 2 code tree `ae8faad1` (local `b4b80d18`, pushed as head `1f3d3b64`): CI run 53143927342 passed all 11 jobs and Security run 53143927358 passed all 4 jobs. Earlier head `429d044e` passed CI run 53142113525/Security run 53142113545; earlier head `22186a82` passed CI run 53135901640/Security run 53135901648; intermediate head `08aa0aeb` failed the Trivy image scan until the images pinned `cryptography==51.0.1`. Docs-only commits after `1f3d3b64` change only documentation files (and therefore the branch head and tree SHAs); Wave 2 code files are unchanged. Current head and run IDs are in the branch history. Local VM caps remain: Docker/kind, live LLM/GitHub/Neo4j and non-CI host drills are unverified here; the release workflow has no runs yet.

| Area | Status |
|---|---|
| Python core, CLI, runner, policy, evidence, findings, remediation, retest, proof, MCP, skills, baseline, watch, telemetry, Wave 1/Wave 2/Wave 3/Wave 4/V3 Wave 1/V3 Wave 2 code | Tested locally on pre-fix Wave 2 tree `68bf7b7d`: 1196 Python tests OK (15 skipped); fixed tree `0276f1c9`: 1203 Python tests OK (15 skipped; PostgreSQL-only tests without `psycopg`/PostgreSQL, native-crypto and positive TLS MITM tests without `cryptography`, console build check, environment-dependent skips). CI run `53143927342` on verified Wave 2 code tree `ae8faad1` (pushed as head `1f3d3b64`) passed all 11 jobs (Python, PostgreSQL, Go, race, coverage, fuzz, console, Docker images, Compose smoke, Kind smoke, Playwright E2E); Security run `53143927358` passed all 4 jobs. Later docs-only commits keep the same Wave 2 code; see the branch Actions history for the current head's runs. Earlier CI `53142113525`/Security `53142113545` passed on head `429d044e`, and CI `53135901640`/Security `53135901648` passed on head `22186a82`. Local VM live PostgreSQL/Docker/Kubernetes/GitHub/providers/browser-driver and real-host drills remain unverified here |
| PostgreSQL store, outbox, pgvector memory, atomic approvals, job leases (v1.0) | Tested earlier against real PostgreSQL 16.2 + pgvector 0.6.2 via `pgserver`: 43 tests OK. Wave 2 fencing/side-effect/outbox-receipt SQL (`tests.test_job_fence`) was **not run locally**; the GitHub Actions PostgreSQL job ran `tests.test_pgstore`, `tests.test_outbox`, `tests.test_memory` and `tests.test_job_fence` on `b0c8565` and passed (run 52787951375) |
| Job fencing and idempotent side effects (V2-03) | Unit/in-memory tests OK (`tests.test_job_fence`, worker lost-lease stop, forge retry against the loopback fake, durable outbox receipts). GitHub Actions PostgreSQL job passed `tests.test_job_fence` on `b0c8565` (run 52787951375); live PostgreSQL and live GitHub retry **not verified locally** |
| Crypto, evidence labels, port/method scope (V2-04) | Unit tests OK: versioned `AEGIS2` default, legacy `AEGIS1` verify, CLI rekey, optional scope entries, egress method checks. Native `cryptography` parity passed in GitHub Actions CI on `b0c8565` (run 52787951375). **Not verified locally:** rootless podman/gVisor and adversarial seccomp syscall blocking |
| Release engineering (V2-06) | Local `scripts/build_release.py` build/verify, tamper and trusted-key tests, clean-install reproduction, SBOM checks, static workflow/E2E checks pass. GitHub Actions CI run 52787951375 on `b0c8565` passed Docker images, Compose smoke, Kind smoke, Playwright E2E, PostgreSQL and native-crypto parity jobs. **Still unverified:** release workflow run (none yet), tagged release, live upgrade/rollback/backup/restore drills and live GitHub/provider/Neo4j checks (see [docs/RELEASE.md](docs/RELEASE.md)) |
| OS sandbox (`unshare` user/mount/PID/net/IPC/UTS namespaces) | Tested on this VM: host files hidden, no host network, read-only work copy, timeout/cleanup. Opt-in seccomp profile install + normal command passed; blocked-syscall behavior not adversarially profiled |
| Go control plane (auth/RBAC, REST, SSE, GraphQL, jobs, static console) | `go test ./...`, `go vet`, `go build` OK (run here with a clean Go 1.23.4 toolchain); v1.0 full-stack smoke against real PostgreSQL OK earlier, not rerun in Wave 2 |
| Full stack (Go + PostgreSQL + Python worker + lab scan + console) | `scripts/full_stack_smoke.py` passed in v1.0; not rerun for Wave 2 (needs the PostgreSQL test venv) |
| React console | v1.0: typecheck, build and 8 unit tests passed; partially clicked through in a browser. Wave 2 E2E specs and fake control plane passed in GitHub Actions Playwright E2E on `b0c8565` (run 52787951375); the local VM is not the verification record for browser E2E |
| Providers, GitHub draft PR, Neo4j sync, OTLP collector | Provider HTTP paths, GitHub REST flow, Neo4j transactional HTTP and OTLP export are tested against **loopback fakes**, not live services |
| Live LLM providers, real Neo4j, real GitHub, real browser driver | **Not tested live here.** The scheduled live-adapter run [52950928832](https://github.com/knarayanareddy/Cerebrus/actions/runs/52950928832) was green only because no secrets were configured; its log says `No live adapter secrets configured; skipping live checks.` |
| Docker images, Docker Compose, Kubernetes manifests | Locally validated structurally only (static deploy/release tests); **not built or deployed locally in this VM**. GitHub Actions CI run 52787951375 on `b0c8565` passed Docker image builds, Compose smoke and Kind smoke |
| Evidence encryption at rest | Implemented and tested; **opt-in** (`--encrypt-evidence`), not the default; new writes use the versioned `AEGIS2` label and legacy `AEGIS1` files still verify |
| Browser sessions | Tool exists but returns `BROWSER_UNAVAILABLE` unless `BROWSER_DRIVER` is configured; a **draft container manifest** exists under `deploy/docker/browser/` but was not built or run here |
| Wave 3 (V2-07..V2-10) | Targeted tests OK: planner/frontier/engine, memory/graph v2, proxy, browser sessions, tool manifests, API intake, proof harnesses (83 targeted tests at round 1; 989 total suite OK, 32 skipped). Loopback fakes and mocks only for proxy upstream, browser driver, external tool binaries, embedding providers and Neo4j. **Not verified locally:** Docker images, PostgreSQL 16 + pgvector execution of `migrations/0003_planner.sql` and `PgVectorMemoryStore` parity, real Nuclei/sqlmap/Semgrep/nmap binaries, live OpenAI/Ollama embeddings, real Chromium/Playwright. GitHub Actions CI on `b0c8565` passed PostgreSQL, Docker, Compose, Kind and Playwright E2E jobs (run 52787951375; the Playwright E2E is console E2E against the loopback fake control plane); real tool binaries and the draft browser-driver container remain unverified |

Evaluation contract and contract smoke check: `python3 benchmarks/run_benchmark.py --out /tmp/aegis-benchmark.json` validates the result schema and evidence for the local lab fixture only; see [docs/EVALUATION.md](docs/EVALUATION.md). It is a contract smoke test, not an effectiveness benchmark. One frozen deterministic local smoke result is published under [releases/benchmarks/](releases/benchmarks/README.md) with its commit and SHA-256; no comparative/public effectiveness result or XBOW score exists yet.

## Quickstart 1 — lab scan, encrypted evidence, viewer

Terminal 1: start the intentionally vulnerable lab app on loopback:

```bash
python3 labs/vulnerable_app/app.py --port 8080
```

Terminal 2: create and approve scope, run the scan, verify the bundle:

```bash
python3 -m aegis scope init --out draft.json --key aegis.key \
  --source-asset repo:local/vulnlab --url http://127.0.0.1:8080/
python3 -m aegis scope approve --roe-in draft.json --roe-out roe.json \
  --key aegis.key --approved-by user_ops
python3 -m aegis run --roe roe.json --key aegis.key --out out/lab \
  --source-asset repo:local/vulnlab --source-root labs/vulnerable_app \
  --url http://127.0.0.1:8080/ --encrypt-evidence
python3 -m aegis evidence verify --bundle out/lab/evidence-bundle --key aegis.key
python3 -m aegis view --run-dir out/lab
```

`scope init` creates an **Ed25519** key file (mode `0600`) by default. Use `--key-scheme hmac-sha256` for the old shared-key format. Both schemes work with every command that takes `--key`. Keep the key out of git. `aegis.key`, `out/`, `.env`, and key files are in `.gitignore`.

The lab scan exits `2` (confirmed findings at or above `--fail-on`, default `high`). `evidence verify --decrypt-to DIR` writes plaintext copies for reviewer use when evidence is encrypted.

## Quickstart 2 — remediation, draft PR, clean retest

After a scan, pick a `VALIDATED` finding for a supported rule (`AEGIS-SECRET-001`, `AEGIS-DEBUG-001`, `AEGIS-TLS-001`, `AEGIS-XSS-001`):

```bash
python3 -m aegis remediate --roe roe.json --key aegis.key \
  --store out/lab/aegis.db --out out/fix \
  --finding-id fnd_... --source-asset repo:local/vulnlab \
  --source-root labs/vulnerable_app --publish local
```

This copies the source to a fresh worktree, applies one narrow fix, checks file/line/dependency/secret/scan constraints, generates and runs a regression test in the sandbox, runs the project's tests if present, stores a redacted evidence artifact, and moves the finding `VALIDATED → FIX_READY`. `--publish local` creates a local git branch and `pr_body.md`; `--publish github --repo owner/name` uses `AEGIS_GITHUB_TOKEN` from the environment to open a **draft** PR (draft: true verified; never merge, push to base, deploy or change review status).

Move the finding to `RETEST_REQUIRED` (the control plane does this through `POST /api/v1/findings/{id}/transition`, or a short script):

```bash
python3 - <<'PY'
from aegis.store import Store
from aegis.evidence import EvidenceStore
from aegis.findings import FindingService
store = Store("out/lab/aegis.db")
ev = EvidenceStore("out/lab/evidence-store")
FindingService(store, ev).transition("fnd_...", "RETEST_REQUIRED", actor="user_ops", reason="draft PR opened")
PY
```

Then retest a **clean rebuilt copy** (for example the remediation worktree directory printed by the previous command):

```bash
python3 -m aegis retest --roe roe.json --key aegis.key \
  --store out/lab/aegis.db --out out/retest \
  --finding-id fnd_... --source-asset repo:local/vulnlab \
  --source-root out/fix/<worktree-dir> --url http://127.0.0.1:8080/
```

Outcome is one of `FIXED` (only with a new completed run, fresh evidence, and an explicit comparison showing matching asset/target/tool versions and a changed source tree), `STILL_REPRODUCIBLE` (finding returns to `VALIDATED`), or `CANNOT_CONFIRM` (incomplete run, environment mismatch or no fresh evidence). Original run artifacts are never erased.

## Quickstart 3 — R3 lab proof (`IMPACT_DEMONSTRATED`)

The default scan caps proof at `REPRODUCED`. To demonstrate impact in the lab, the RoE must allow R3, `proof.lab_demo`, and the lab app must be the pinned lab fixture:

```bash
python3 -m aegis scope init --out draft-r3.json --key aegis.key \
  --source-asset repo:local/vulnlab --url http://127.0.0.1:8080/ \
  --max-risk R3 --allow-tool source.list --allow-tool source.read \
  --allow-tool code.scan --allow-tool http.observe --allow-tool proof.lab_demo
python3 -m aegis scope approve --roe-in draft-r3.json --roe-out roe-r3.json \
  --key aegis.key --approved-by user_ops
# run the scan as in Quickstart 1, then:
python3 -m aegis prove prepare --roe roe-r3.json --key aegis.key \
  --store out/lab-r3/aegis.db --finding-id fnd_... \
  --source-root labs/vulnerable_app --url http://127.0.0.1:8080/
```

`prove prepare` prints two distinct actions (prover and proof verifier) with distinct ids and action hashes (different canaries). Each approval is bound to its own action hash. Approve each with a **strong** approval, then execute both:

```bash
python3 -m aegis approve --store out/lab-r3/aegis.db --roe roe-r3.json --key aegis.key \
  --action-id act_prover --approved-by user_ops --strength strong
python3 -m aegis approve --store out/lab-r3/aegis.db --roe roe-r3.json --key aegis.key \
  --action-id act_verifier --approved-by user_ops --strength strong
python3 -m aegis prove execute --roe roe-r3.json --key aegis.key \
  --store out/lab-r3/aegis.db --finding-id fnd_... \
  --source-root labs/vulnerable_app --url http://127.0.0.1:8080/ \
  --action-id-prover act_prover --action-id-verifier act_verifier
```

The `proof.lab_demo` tool runs a fixed harness in the OS sandbox with loopback-only networking, checks the pinned lab app hash (`LAB_APP_SHA256` in `aegis/tools_active.py`), demonstrates the issue with a canary, destroys the sandbox, and never returns secret values. `FindingService.record_proof` re-reads both evidence artifacts in the trusted layer and requires `impact_demonstrated: true`, `cleanup: sandbox_destroyed`, matching rule/asset/finding, two distinct proof actions and two distinct actors before setting `IMPACT_DEMONSTRATED`. Supported rules for the demo: `AEGIS-XSS-001`, `AEGIS-SECRET-001`, `AEGIS-SQL-001`; other rules report `PROOF_UNAVAILABLE`.

## Quickstart 4 — control plane, PostgreSQL, worker, console

Requirements: Go 1.23+, PostgreSQL 16 with pgvector, Python 3.12 with `psycopg[binary]` for the worker (`pip install "psycopg[binary]"`), Node 20+ to build the console.

```bash
# 1. Build console and control plane
npm --prefix console ci && npm --prefix console run build
(cd controlplane && go build -o /tmp/aegis-controlplane ./cmd/aegis-controlplane)

# 2. Start PostgreSQL 16 + pgvector (or use `deploy/docker-compose.yml` on a host with Docker)
#    Then set up an approved RoE with scope init/approve as above.

# 3. Start the control plane (applies sorted migrations/*.sql: 0001_init.sql, 0002_job_fence.sql, 0003_planner.sql)
AEGIS_DATABASE_URL='postgresql://aegis:password@127.0.0.1:5432/aegis' \
AEGIS_LISTEN_ADDR='127.0.0.1:8080' \
AEGIS_RUNS_DIR="$PWD/runs" AEGIS_CONSOLE_DIR="$PWD/console/dist" \
AEGIS_BOOTSTRAP_ADMIN_USER='admin' AEGIS_BOOTSTRAP_ADMIN_PASSWORD='change-this-now-123' \
/tmp/aegis-controlplane

# 4. Start a worker (holds the operator key; the control plane never does)
python3 -m aegis worker --dsn 'postgresql://aegis:password@127.0.0.1:5432/aegis' \
  --key aegis.key --out-root runs --poll-interval 1
```

Open `http://127.0.0.1:8080/` and log in. The console has Dashboard, Runs (with a New run form), Findings (lifecycle actions, remediation, retest), Approvals/Actions, Agent tree/exploration graph, Coverage, Remediations, and an admin Users & tokens view. API docs are in [schemas/openapi.yaml](schemas/openapi.yaml); GraphQL is read-only at `POST /api/v1/graphql`; SSE is `GET /api/v1/events/stream` (Bearer token for non-browser clients, or a single-use ticket from `POST /api/v1/events/ticket` for EventSource; `?token=` is rejected; `Last-Event-ID` replay is supported).

Example API calls (admin bootstrap):

```bash
BASE=http://127.0.0.1:8080
TOKEN=$(curl -s "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"change-this-now-123"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -s "$BASE/api/v1/me" -H "Authorization: Bearer $TOKEN"
curl -s "$BASE/api/v1/users" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"operator1","password":"operator-password-123","role":"operator"}'
curl -s "$BASE/api/v1/runs" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d "{\"roe\": $(cat roe.json), \"source_asset\":\"repo:local/vulnlab\", \"source_root\":\"$PWD/labs/vulnerable_app\", \"target_url\":\"http://127.0.0.1:8081/\", \"encrypt_evidence\": true}"
```

Roles: `viewer` (read), `operator` (enqueue runs, pause/cancel/resume, remediation/retest, retry jobs), `approver` (approve stored actions, resolve findings), `admin` (users, tokens, everything). Passwords are scrypt-hashed; session and API tokens are stored as hashes; every `/api/v1` route checks auth and role.

For a self-contained check on this VM, see `scripts/full_stack_smoke.py` (uses the test venv with `pgserver`).

## Commands

All commands print one JSON document to stdout except `view` and `mcp serve` (stdio JSON-RPC). Run `python3 -m aegis <command> --help` for flags.

| Command | Purpose |
|---|---|
| `scope init [--key-scheme ed25519\|hmac-sha256] ...` | Write a DRAFT RoE; create the key if missing (Ed25519 default) |
| `scope approve` / `scope revoke` / `scope validate` | Sign, revoke or validate the RoE |
| `approve --store DB --roe ... --action-id ... --approved-by ID [--strength standard\|strong]` | Sign an approval bound to one stored action hash |
| `run --roe --key --out [--store DB\|--store-dsn DSN] [--source-asset A --source-root DIR] [--url URL] [--fail-on SEV] [--run-id ID] [--encrypt-evidence] [--baseline FILE] [--control-file PATH] [--telemetry-endpoint URL]` | Run one scan; re-run with the same `--run-id`/`--out` to resume |
| `pause --run-id ID --out DIR` / `cancel --run-id ID --out DIR` / `resume --run-id ID --out DIR` | Write the file-backed control marker; the running scan exits `7` (paused) or `4` (cancelled) at its next checkpoint |
| `evidence verify --bundle DIR [--key K] [--previous-key K]... [--decrypt-to DIR]` | Verify an evidence bundle offline; handles HMAC/Ed25519 signatures and encrypted bundles, including old-key artifacts after rotation |
| `evidence rekey --dir DIR --key OLD --new-key NEW [--previous-key OLD] [--store DB\|--store-dsn DSN]` | Re-encrypt stored evidence artifacts under the new key (`AEGIS2` label), update metadata, and with a store update persisted artifact records (without a store, old records fail closed) |
| `remediate --roe --key --store DB --out DIR --finding-id ID --source-asset A --source-root DIR [--publish local\|github --repo O/R --base-branch B]` | Constrained patch + verification + optional draft PR; moves `VALIDATED → FIX_READY` |
| `retest --roe --key --store DB --out DIR --finding-id ID --source-asset A --source-root CLEAN_DIR [--url URL]` | Clean retest; `FIXED`, `STILL_REPRODUCIBLE` or `CANNOT_CONFIRM` |
| `prove prepare` / `prove execute` | Two-action R3 lab proof with two strong approvals |
| `watch --roe --key --out DIR --source-asset A --source-root DIR [--url URL] [--interval S] [--max-cycles N]` | Re-run the scan when source state changes |
| `baseline create --findings FILE --out FILE [--key K] [--strict]` / `baseline verify --file FILE [--key K]` | Build/verify a triaged baseline (only `FALSE_POSITIVE`/`ACCEPTED_RISK`, matched by dedup key) |
| `skill sign --dir DIR --key PRIVATE_KEY` / `skill verify --dir DIR --trust-key PUB\|--trust-file FILE [--allow-untrusted]` | Ed25519-signed, data-only skill packs; trust anchor required by default |
| `mcp serve --roe --key --store [--source-asset A --source-root DIR] [--url URL] [--allow-tool NAME]` | MCP stdio server; allowlisted tools go through the action broker |
| `memory add` / `memory search` | Advisory semantic memory (SQLite default; optional PostgreSQL/pgvector via `--store-dsn`) |
| `graph export --store DB --engagement ID [--out FILE]` / `graph sync ...` | Graph JSON export; optional Neo4j sync via `AEGIS_NEO4J_URL`/`USERNAME`/`PASSWORD` |
| `triage --roe --key --store DB --finding-id ID [--llm]` | Explain a finding; optional untrusted LLM suggestion; never changes state |
| `plan --roe --key [--source-asset --url] [--llm]` | Deterministic OPPLAN; optional LLM proposal (never adopted automatically) |
| `worker --dsn DSN --key KEY --out-root DIR [--evidence-root DIR] [--once] [--encrypt-evidence]` | Control-plane queue worker (run/resume/transition/approve/remediate/retest jobs; leases, fence tokens, reclaim, idempotent draft-PR and outbox side effects) |
| `view --run-dir DIR [--port 8765]` | Loopback-only, token-protected local viewer |

New command exit notes (also in each command's `--help`): `remediate` returns `0` when `VERIFIED`/`PUBLISHED`, `5` for invalid input/unsupported finding, `6` when rejected or publishing failed, `3` for an invalid/denied RoE; `retest` returns `0` for a completed outcome (`FIXED`, `STILL_REPRODUCIBLE`, `CANNOT_CONFIRM`), `5` for an invalid precondition, `3` for an invalid/denied RoE, `1` for `ERROR`; `prove execute` returns `0` only when proved, `6` when pending/denied/not proved, `3` for an invalid/denied RoE; `skill verify` returns `3` without a trust anchor unless `--allow-untrusted`, `1` for an invalid pack or signature. `pause`/`cancel`/`resume` write `<out>/.control.json` (default); the scan exits `7` (paused) or `4` (cancelled) at its next checkpoint, and resume needs the same `--run-id` and `--out`.

## Exit codes (scan)

Precedence when several apply: `1 > 3 > 4 > 7 > 6 > 2 > 0`. Incomplete (`6`) takes precedence over findings (`2`): a run with findings and any cap/truncation or unaccounted coverage exits `6`, not `2`.

| Code | Meaning |
|---|---|
| `0` | Clean: run complete, no unsuppressed confirmed finding at or above `--fail-on` |
| `1` | Infrastructure error (report/evidence write failure, unexpected error) |
| `2` | Confirmed finding at or above `--fail-on` (VALIDATED or later), not suppressed by the baseline |
| `3` | Policy denial: bad/tampered/revoked/unapproved RoE, outside window, out-of-scope target, changed RoE revision on resume |
| `4` | Cancelled by the operator (`RunControl` API or `aegis cancel`); a cancelled run cannot resume |
| `5` | Invalid input (bad arguments, missing files, bad `--fail-on`, missing source root, bad signed baseline) |
| `6` | Incomplete: blocked/unaccounted coverage, blocked objective, supervisor termination, pending approvals, or any scan cap/truncation — source-list cap (200 entries / depth 12), agent `max_files` cap (50), source-digest cap (500 files / 20 MB), source-list/digest walk budget, skipped symlinks/oversized/unreadable/binary files, or remediation `SOURCE_TREE_TRUNCATED` |
| `7` | Paused by the operator (`RunControl` API or `aegis pause`); resume with the same `--run-id`/`--out` and `aegis resume` |

Pause/cancel markers are `<out>/.control.json` (or `--control-file`), written atomically with mode `0600`. A missing or corrupt marker means `run`.

## Outputs in a run directory

- `run-manifest.json` — run metadata: RoE revision/hash, status, exit code, tool versions, budget, counts, expected/actual coverage, unaccounted coverage, incomplete reasons, denied actions, pending approvals, limitations, optional `baseline` and `encryption` fields, plus `coverage_accounting` (per-engine counts, skipped reasons, `incomplete`) and `truncation_reasons`.
- `findings.json` — this run's findings and status; earlier findings under `carried_over` are counted separately. Baselined findings are listed separately. Also carries `exit_code`, `incomplete`, `incomplete_reasons`, and `coverage_accounting`; an incomplete run must not be read as clean even with an empty findings list.
- `findings.sarif` — SARIF 2.1.0 with this run's confirmed findings; baselined results carry `suppressions` matched only by `partialFingerprints.aegisDedupKey`. Adds `runs[0].properties` (`aegisIncomplete`, `aegisIncompleteReasons`, `aegisTruncatedEngines`) and `runs[0].invocations` (`executionSuccessful: false`, `exitCode`).
- `report.md` — human report with escaping for untrusted text, a file/rule coverage accounting table, truncation or cap reasons, and a separate baselined/carried-over/unverified listing.
- `evidence-bundle/` — raw/redacted artifacts, metadata, and a signed manifest (HMAC or Ed25519; encrypted artifacts stay ciphertext). Verify with `evidence verify`.
- `aegis.db` — SQLite store (unless `--store`, `--store-dsn` or the worker's PostgreSQL is used). Evidence defaults to `<out>/evidence-store` even with PostgreSQL; the worker uses one shared `<out-root>/evidence-store` via `evidence_root`.
- `evidence-store/` — content-addressed evidence. Raw files may contain secrets; use redacted copies. With `--encrypt-evidence`, files are ChaCha20-Poly1305 ciphertext under a key derived from the operator key; new writes use the versioned `AEGIS2` header (`chacha20-poly1305:v2:pure` or `:native`) and legacy `AEGIS1` files still decrypt/verify. Metadata is not encrypted.

## Security notes and limits

- **Keys:** operator key files are mode `0600`; `load_signing_key` rejects group/other permissions. Ed25519 keys are JSON (`scheme`, `private_key`, `public_key`) and HMAC keys stay hex text. Ed25519 and ChaCha20-Poly1305 are implemented in pure Python in `aegis/crypto.py` and verified against RFC 8032/8439 vectors; they are **not constant-time or side-channel hardened**. An optional lazy `cryptography` backend exists for Ed25519 and ChaCha20-Poly1305 with versioned labels (`ed25519:v1:native`, `chacha20-poly1305:v2:native`); it is selected only by trusted local code, unknown labels fail closed, and jobs/model output cannot select a backend. The pure-Python path remains the default when `cryptography` is absent (as in this VM, so native parity tests skipped here).
- **Signing scope:** RoE, approvals and evidence-bundle signatures use Ed25519 (new default) or HMAC-SHA256. Approvals bind tenant, engagement, action hash, RoE revision and strength; they are single-use (atomic conditional update on PostgreSQL) and expire. R3 requires `strong`.
- **OS sandbox:** R2/R3 tools (`terminal.session`, `python.session`, `browser.session`, `proof.lab_demo`) and remediation tests run in Linux user/mount/PID/network/IPC/UTS namespaces via `unshare`, with a minimal chroot, read-only work copy, no host network, rlimits, timeout and cleanup. If namespaces are unavailable the sandbox **fails closed** (`allow_insecure` is a library-only opt-in labeled `rlimit-only`). A **library-only opt-in** seccomp-bpf profile (`seccomp=True`, `aegis-seccomp-v1`) and rootless podman/gVisor (`runsc`) builder/runner fail closed when requested but unavailable; neither is enabled by the default CLI scan; the V3 Wave 2 worker image sets `AEGIS_SANDBOX_MODE=production` (seccomp required, no insecure fallback) and `AEGIS_REQUIRE_NATIVE_CRYPTO=1` (native crypto required), but the image was not built or run in this VM and positive native-crypto behavior was not tested here. The seccomp profile install and a normal sandbox command were exercised here, but blocked-syscall behavior was not adversarially profiled; podman/gVisor was not run (binaries absent). It shares the host kernel; AppArmor and default-on stronger isolation remain future work. **R0/R1 tools still run in-process.**
- **Browser sessions:** `browser.session` needs an external `BROWSER_DRIVER` implementing the JSON protocol in `aegis/sessions.py`. A draft browser driver container manifest exists (`deploy/docker/browser/`, unbuilt and unverified here; it is not a claim of hardened runtime posture, and the container runtime must provide the isolation). Without a configured driver the tool returns `BROWSER_UNAVAILABLE`. Session records redact query strings to a hash.
- **R3 lab proof:** only for loopback targets, only for the lab fixture pinned by `LAB_APP_SHA256` + marker `AegisVulnLab/0.1`, and only with two distinct proof actions and actors, two strong approvals, signed. Editing the lab app requires updating the pinned hash. No real-data or destructive proof exists.
- **LLM gateway:** built-in agents never call a model. `plan --llm` and `triage --llm` use configured providers. The signed RoE `external_model_content` policy is enforced: `redacted` allows external providers with mandatory redaction, `none` refuses external providers (local Ollama may run, still redacted), any other value refuses all providers. LLM output is untrusted, fenced, schema-checked and never changes authoritative state.
- **Memory and Neo4j:** memory is advisory (never creates findings/approvals/assets), redacted, and strictly tenant-filtered. `graph sync` uses `AEGIS_NEO4J_*` environment variables and requires HTTPS for non-loopback URLs. The Neo4j adapter and GitHub draft-PR flow were tested against loopback fakes, not live services.
- **Control plane:** scrypt password hashes, hashed session/API tokens, RBAC on every `/api/v1` route, login rate limiting, JSON body limits, security headers, request IDs, redacted logs, and no operator key in the control plane (approvals are signed by the worker). Token scopes can only reduce a role, and `tenant:<id>` token scopes are **admin-only**; non-admins mint tokens for their own tenant only. SSE browser streams use short-lived single-use tickets from `POST /api/v1/events/ticket`; `?token=` in a URL is rejected. `/metrics` requires an admin bearer token or `AEGIS_METRICS_TOKEN` (no anonymous scrape). Local accounts support stdlib TOTP MFA with single-use login challenges. Stream tickets and MFA challenges are in process memory (single-replica assumption); OIDC/SAML federation is not implemented. The deployment is single-tenant `default`; tenant columns and filters exist and are tested, but hosting multiple customers on one deployment needs a separate review. Jobs carry a monotonic `fence_token` (`migrations/0002_job_fence.sql`): claim/reclaim/retry bump it, every worker state write is checked against it, and a stale attempt receives `StaleFenceError` and writes nothing. The heartbeat sets a lost-lease event that stops further worker steps and broker actions; a scan already inside one long action stops at its next lease check or write. Draft-PR publishing and outbox delivery use durable idempotency records; outbox receipts have bounded retry and stale-claim recovery. **Not verified here:** live PostgreSQL execution of the fence/side-effect/receipt SQL (no server or `psycopg`); the CI postgres job runs `tests.test_job_fence`.
- **Deployment:** Dockerfiles, Compose, Kubernetes manifests and observability configs are starting points only; nothing was built or deployed here. Manifests set non-root, read-only root FS, dropped capabilities, seccomp RuntimeDefault, default-deny NetworkPolicy and resource limits. TLS is not configured in the manifests; terminate it at an ingress or use the structural `deploy/tls/` nginx example (unverified here). Wave 2 adds Compose, kind and Playwright E2E CI jobs, a draft-release workflow with SBOM/provenance signing, release scripts and recorded unverified labels in [docs/RELEASE.md](docs/RELEASE.md); these run only in CI or on a real host.
- **Encryption at rest:** opt-in for evidence. Metadata, reports and stores remain plaintext (owner-only permissions). New encrypted artifacts use the versioned `AEGIS2` label; key rotation is supported with `EvidenceStore(previous_cipher_keys=...)`, `verify_bundle(..., previous_cipher_keys=...)`, and CLI `evidence rekey` (with `--store`/`--store-dsn` to update persisted artifact records) / `evidence verify --previous-key`. Retention defaults are defined by data class; operator-driven `scripts/retention_job.py` (dry-run by default, explicit `--apply --yes`) and `scripts/rotate_keys.py` are documented in `docs/OPERATIONS.md` (no built-in scheduler; live drills unverified here).
- **Baselines:** only `FALSE_POSITIVE`/`ACCEPTED_RISK` findings with a trusted dedup key can be baselined; never matched by title. A signed baseline is verified on `run`; an unsigned baseline is accepted as an explicit operator file and documented as unsigned.
- **Scope:** host/CIDR/repo level by default. Optional signed-RoE entries restrict port and protocol (`host:port`, `[v6]:port`, `*.domain:port`, `http://host[:port]`, `https://host[:port]`) and HTTP methods (`method:GET`, `method:GET,HEAD`; include allows, exclude denies). Malformed new-syntax entries fail closed. Method scope is checked in policy and again in the egress guard for each request and redirect. HTTP observation is GET/HEAD only with pinned IPs, manual redirect re-checks and TLS verification. Active probe and proof demo are bounded and loopback/lab constrained.
- **Not claimed:** autonomous exploitation, guaranteed findings, enterprise-grade isolation, tamper-proof storage, or live verification of cloud providers/GitHub/Neo4j/Docker/Kubernetes in this VM.

More detail: [docs/ARCHITECTURE_V1.md](docs/ARCHITECTURE_V1.md), [docs/ARCHITECTURE_V2.md](docs/ARCHITECTURE_V2.md), [docs/ARCHITECTURE_V4.md](docs/ARCHITECTURE_V4.md), [docs/ARCHITECTURE_V3_ADDENDUM.md](docs/ARCHITECTURE_V3_ADDENDUM.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/PRODUCT_CHARTER.md](docs/PRODUCT_CHARTER.md), [docs/OPERATIONS.md](docs/OPERATIONS.md), [docs/SUPPLY_CHAIN.md](docs/SUPPLY_CHAIN.md), [docs/BENCHMARKS.md](docs/BENCHMARKS.md), [docs/DRILLS.md](docs/DRILLS.md), [docs/PROVENANCE.md](docs/PROVENANCE.md), [releases/benchmarks/README.md](releases/benchmarks/README.md), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [docs/adr/](docs/adr/), [docs/reviews/](docs/reviews/), [deploy/README.md](deploy/README.md), [console/README.md](console/README.md), [skills/README.md](skills/README.md), [examples/README.md](examples/README.md).

## Optional adapters and how to use them

- **Wave 3 engine and tooling (library/worker path):** the default scan and CLI are unchanged; there is no new CLI flag for these. Use them from Python or a worker payload:
  - Autonomous engine: `run_scan(roe, ..., engine="autonomous")` or construct `aegis.planner.AutonomousEngine(store=..., evidence_store=..., ...)` directly. `aegis.planner` holds `GoalStore` and `FactStore`; `aegis.frontier.Frontier` holds atomic claims, leases and fences. The worker accepts `"engine": "autonomous"` in a run job payload; the manifest includes `engine` only when it is non-default.
  - Recording proxy: `RecordingProxy(guard, engagement_id=..., tenant_id=..., store=store, evidence_store=evidence).start()` from `aegis.proxy` (loopback bind only; `CONNECT` defaults to TLS MITM with an ephemeral CA and fails closed with `MITM_CRYPTO_UNAVAILABLE` when native `cryptography` is absent; set `AEGIS_PROXY_CONNECT_MODE=refuse` to disable MITM; writes redacted `proxy_receipts`; see `docs/OPERATIONS.md` for the Wave 2 environment variables). The container entrypoint `deploy/docker/proxy/proxy_entry.py` requires `AEGIS_PROXY_SCOPE_INCLUDE`, `AEGIS_STORE_PATH`, `AEGIS_EVIDENCE_DIR`, `AEGIS_TENANT_ID` and `AEGIS_ENGAGEMENT_ID`.
  - Manifest tools: `register_manifest_tools(ToolRegistry())` from `aegis.tool_manifests` registers opt-in `nuclei.scan`, `sqlmap.test`, `semgrep.scan`, `nmap.scan`; the default registry is unchanged. API intake: `parse_api_spec(text)` or `register_api_intake_tool(registry)` (`api.endpoints`).
  - Reversible investigation harnesses: `register_proof_harness_tools(registry)` from `aegis.proof_harnesses` registers loopback reproduction/corroboration probes (`xss_canary`, `reflected_canary`, `sql_canary`, `auth_diff`). Under contract `aegis-proof-v2` they are non-impact-capable (`xss_canary`/`reflected_canary`/`sql_canary` cap at `REPRODUCED`; `auth_diff` caps at `CORROBORATED`). `FindingService.record_proof()` rejects these four harnesses' impact claims. `IMPACT_DEMONSTRATED` is accepted for three pinned paths: `proof.lab_demo`, and the Wave 2 loopback-only `idor_two_account` (non-privileged fixture principals only, measured pinned lab fixture hash, same-origin distinct object paths, private admin-object negative control, own-object identity) and `ssrf_callback` (measured pinned lab fixture hash, same-origin `/lab/ssrf/*` paths, zero-baseline callback ledger, negative fetch control). Each still requires two distinct proof actions and actors and two signed strong approvals. The class-specific browser-execution impact oracle remains deferred to V3-04; `aegis-proof-v1` payloads fail closed. The canary probe is in-band reflection (`reflected_canary`), not an out-of-band callback.
  - Memory and sessions: `aegis.memory` versioned search/reindex/invalidate accepts embedding providers from `aegis.providers` (hashed fallback; OpenAI/Ollama optional); `SessionManager.history(session_id)` reads persisted session chunks; browser sessions need a configured `BROWSER_DRIVER`.
- **LLM specialists:** `python3 -m aegis plan --llm` (OPPLAN proposal), `python3 -m aegis triage --llm` (finding explanation). Configure `AEGIS_PROVIDER_HIGH/MID/LOW` plus `OPENAI_API_KEY`/`ANTHROPIC_API_KEY`/`OLLAMA_MODEL` (see `aegis/gateway.py:gateway_from_env`). Without providers the commands exit `6`. `PatchSpecialist` is optionally wired into `RemediationWorker` only when every `PatchConstraints` check passes; deterministic fixers stay authoritative and no merge/deploy occurs.
- **Semantic memory:** `aegis memory add/search` (SQLite default; `--store-dsn` with `psycopg` for pgvector `memories` table). `PgVectorMemoryStore` is the library class.
- **Neo4j:** `AEGIS_NEO4J_URL=https://... aegis graph sync ...`; without it the command exits `6`. `GraphRepository` JSON export works offline.
- **OTLP telemetry:** set `OTEL_EXPORTER_OTLP_ENDPOINT` (and optional `OTEL_EXPORTER_OTLP_HEADERS`) for the CLI/worker; spans and metrics are redacted and truncated. Disabled by default. The **Go control plane exports Prometheus `/metrics` and request logs, not OTLP spans**; use the collector/prometheus config in `deploy/observability/`.
- **Skill packs:** `skills/examples/aegis-baseline/` is an unsigned template; `python3 scripts/sign_example_skill.py --out /tmp/aegis-skill --key /tmp/publisher.key` signs a copy and writes `*.publisher.pub`/`*.trusted_keys.json` next to it for `aegis skill verify --trust-file`. Skills are data only and cannot change scope, approvals or tool sets.
- **MCP client:** `aegis.mcp.MCPClient` / `MCPToolAdapter` wrap external MCP stdio servers as R2/R3 tools; the built-in MCP server is `aegis mcp serve`.

## Tests

```bash
# Python (stdlib; PostgreSQL tests skip cleanly)
python3 -m unittest discover -s tests -t .

# PostgreSQL 16 + pgvector tests (test venv has pgserver + psycopg; CI runs these)
.tools/venv/bin/python -m unittest tests.test_pgstore tests.test_job_fence tests.test_outbox tests.test_memory

# Native cryptography backend parity (optional; test-only install; CI does this)
python3 -m pip install "cryptography==51.0.1"
python3 -m unittest tests.test_crypto_native tests.test_crypto tests.test_evidence_encryption

# Go control plane
PATH="$PWD/.tools/go/bin:$PATH" go -C controlplane test ./...
PATH="$PWD/.tools/go/bin:$PATH" go -C controlplane vet ./...
PATH="$PWD/.tools/go/bin:$PATH" go -C controlplane build ./...

# Real PostgreSQL integration smoke (Go + pgserver)
.tools/venv/bin/python controlplane/scripts/integration_smoke.py

# Full stack: Go + PostgreSQL + worker + lab scan + console
.tools/venv/bin/python scripts/full_stack_smoke.py

# Console
npm --prefix console ci && npm --prefix console run typecheck && npm --prefix console test && npm --prefix console run build

# Deployment manifests and release/CI artifacts
python3 -m unittest tests.test_deploy_manifests tests.test_release_artifacts

# Wave 4 checks (locally verified; GitHub Actions CI/Security on b0c8565 passed; live drills and live adapters remain unverified here)
python3 benchmarks/publish_result.py --check releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json
python3 fuzz/run_fuzz.py --seconds 0.2 --max-cases 200
python3 scripts/scan_secrets.py
python3 scripts/check_exceptions.py
python3 scripts/chaos_drill.py --out /tmp/aegis-chaos.json --pretty
python3 scripts/scale_benchmark.py --out /tmp/aegis-scale.json
cd controlplane && go test -count=1 -coverprofile=/tmp/aegis-cover.out ./... && cd .. \
  && python3 scripts/check_go_coverage.py --profile /tmp/aegis-cover.out

# Release build and verification (see docs/RELEASE.md for trusted public key usage)
python3 scripts/build_release.py --version v1.0.0 --out /tmp/aegis-release
# save the published public key from release notes/repo as release.pub.json first
python3 scripts/build_release.py --verify /tmp/aegis-release --public-key release.pub.json
python3 scripts/check_clean_install.py --artifact /tmp/aegis-release/cerebrus-aegis-v1.0.0.tar.gz

# Browser E2E (CI job e2e passed on b0c8565, run 52787951375; local runs need Playwright browsers)
npm --prefix console ci && npm --prefix console run build
npm --prefix tests/e2e ci && npm --prefix tests/e2e exec -- playwright install chromium && npm --prefix tests/e2e test
```

Tests never touch the internet; HTTP providers, GitHub and Neo4j are exercised against loopback fakes. `.tools/` is a local toolchain/venv directory and is git-ignored.

## Layout

```text
aegis/              Python package (core, crypto, sandbox, tools, remediation, forge, retest,
                    providers, gateway, specialists, memory, graph, pgstore, outbox, worker, cli)
controlplane/       Go REST/SSE/GraphQL control plane (pgx, scrypt, RBAC, jobs, static console)
console/            React + TypeScript + Vite operator console
migrations/         PostgreSQL schema + idempotent migrations (0001 init, 0002 job fencing/side effects/outbox receipts, 0003 planner/proxy/browser state, 0004 identity/MFA columns, 0005 append-only audit-gap guards)
labs/vulnerable_app Deliberately vulnerable loopback fixture (never deploy)
schemas/            OpenAPI 3.1 + JSON Schemas
skills/             Example unsigned skill-pack template (sign with scripts/sign_example_skill.py)
deploy/             Dockerfiles, Compose, Kubernetes manifests, observability configs
scripts/            Smoke tests, release build/verify, clean-install check, live-adapter checks, skill signing, retention/rotation, chaos/scale, secret/coverage checks
fuzz/               Bounded fuzz runner, versioned corpora, crash replay policy
security/           Exception registry, coverage thresholds, scan pins/ignore files
releases/benchmarks/ Immutable checksummed evaluation results (local smoke only)
tests/              unittest suites (Python; Go tests live under controlplane/)
tests/e2e/          Standalone Playwright E2E package and loopback fake control plane
docs/               Charter, threat model, architecture + addendum, ADRs, provenance, review reports
roadmap-app/        Original AEGIS design brief (reference only)
```

## License and third-party components

Cerebrus is Apache License 2.0 (`LICENSE`). No upstream code was copied. Third-party components used by the Go control plane, console, optional worker persistence, container images and test tooling are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [docs/PROVENANCE.md](docs/PROVENANCE.md). See [docs/LICENSE_DECISION.md](docs/LICENSE_DECISION.md).
