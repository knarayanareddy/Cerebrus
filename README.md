# Cerebrus — AEGIS v1.0

**Evidence-first authorized assessment platform.** v1.0 extends the v0.1 core with a constrained fix-and-retest loop, an OS sandbox, R2/R3 lab validation, a Go/PostgreSQL control plane, and a React console. It is inspired by patterns from Decepticon, PentAGI, ARTEX and Strix. It is **not** a drop-in replacement for them, is **not** production ready, and does **not** claim to be better than all four. Pinned baselines and the capability matrix are in [docs/UPSTREAM_MAPPING.md](docs/UPSTREAM_MAPPING.md).

> Use only on systems you own or have explicit written authorization to assess. Built for local labs and loopback targets. Do not point it at third-party systems.

## What this is (three layers, kept separate)

**(a) Default deterministic scanner — runs today, no LLM.** Signed scope (RoE) with **Ed25519** (default for new keys) or HMAC-SHA256, deterministic admission gate, and signed single-use approvals. A fixed four-role sequence (`recon`, `code_audit`, `web_test`, `verify`) runs R0/R1 tools (`source.list`, `source.read`, `code.scan` with nine line regexes, passive `http.observe` with GET/HEAD), R2 `http.active_probe` and sandbox terminal/Python sessions, and R3 `proof.lab_demo` in an **OS namespace sandbox**. It includes a finding lifecycle, reports (SARIF, JSON, Markdown), constrained deterministic remediation for four rules, and a clean-retest loop with `FIX_READY` → `RETEST_REQUIRED` → `FIXED`. `IMPACT_DEMONSTRATED` is produced only by the explicit two-action R3 lab proof with two signed strong approvals, for the pinned lab fixture only. Host scope only; **no port scope**.

**(b) Optional adapters — present, not on the default scan path.** LLM gateway and untrusted specialists (`plan --llm`, `triage --llm`; OpenAI-compatible, Anthropic, Ollama; tested against loopback fakes, no live provider tested here), advisory memory (`aegis memory add/search`; SQLite or optional pgvector, 64-dim hashed bag-of-words), graph export and optional Neo4j sync (fake-tested), `browser.session` (needs an external `BROWSER_DRIVER`; none is shipped, so it returns `BROWSER_UNAVAILABLE`), the **Go control plane** with **PostgreSQL 16 + pgvector**, REST/SSE, read-only GraphQL, job queue and Python worker, the **React console**, **MCP** server/client adapters, signed **skill packs**, **SARIF baseline suppression**, **watch mode**, **multi-user auth/RBAC**, opt-in **evidence encryption at rest**, **CLI pause/cancel**, and OTLP telemetry export. Docker/Compose/Kubernetes manifests are structurally validated only.

**(c) Roadmap — not built.** An autonomous LLM planner–worker loop, a recording MITM proxy and shipped Playwright driver, persistent PTY/tmux sessions, real security tools (Nuclei, sqlmap, Semgrep, nmap), general dynamic proof beyond the lab fixture, real semantic embeddings and an active dual graph, native constant-time crypto, seccomp/container isolation, job fencing, port scope, public benchmarks, and signed releases. See [docs/ROADMAP_V2.md](docs/ROADMAP_V2.md) and [docs/EXPERTS_V2.md](docs/EXPERTS_V2.md).

**What v1.0 does not do.** It does not run autonomous LLM attack loops. It has no shipped browser driver, no MITM traffic recorder, and no general dynamic proof. It does not run persistence, C2, lateral movement, credential dumping, destructive actions, or real-data exfiltration; those stay rejected by [docs/PRODUCT_CHARTER.md](docs/PRODUCT_CHARTER.md).

v1.0 is the v0.1 core plus the v1.0 extension described in [docs/ARCHITECTURE_V1.md](docs/ARCHITECTURE_V1.md).

## Verification status (read this first)

Tested in this VM on 2026-12-29 (Linux, no Docker daemon, no Kubernetes cluster, no live provider keys, no browser driver, no Neo4j server):

| Area | Status |
|---|---|
| Python core, CLI, runner, policy, evidence, findings, remediation, retest, proof, MCP, skills, baseline, watch, telemetry | Tested: 750 Python tests OK (9 skipped: PostgreSQL-only tests without the test venv and the console build check without `console/dist`; count includes Wave 1 and fix-round tests) |
| PostgreSQL store, outbox, pgvector memory, atomic approvals, job leases | Tested against real PostgreSQL 16.2 + pgvector 0.6.2 via `pgserver`: 43 tests OK |
| OS sandbox (`unshare` user/mount/PID/net/IPC/UTS namespaces) | Tested on this VM: host files hidden, no host network, read-only work copy, timeout/cleanup |
| Go control plane (auth/RBAC, REST, SSE, GraphQL, jobs, static console) | `go test ./...`, `go vet`, `go build` OK; full-stack smoke against real PostgreSQL OK |
| Full stack (Go + PostgreSQL + Python worker + lab scan + console) | `scripts/full_stack_smoke.py` OK: 12 validated findings through the API, 61 events, 26 graph nodes |
| React console | Typecheck, build and 8 unit tests pass; partially clicked through in a browser against the live Go + PostgreSQL + worker stack (login, queue a run via New run, run job DONE, findings list/detail, agent tree after reload, Approvals/Admin render). **Not verified in the browser:** approval/remediation/retest submission clicks, other screen sizes, and the engagement-picker refresh fix after its rebuild |
| Providers, GitHub draft PR, Neo4j sync, OTLP collector | Provider HTTP paths, GitHub REST flow, Neo4j transactional HTTP and OTLP export are tested against **loopback fakes**, not live services |
| Live LLM providers, real Neo4j, real GitHub, real browser driver | **Not tested here** (no keys, servers or driver) |
| Docker images, Docker Compose, Kubernetes manifests | Validated structurally only (24 tests); **never built or deployed here** |
| Evidence encryption at rest | Implemented and tested; **opt-in** (`--encrypt-evidence`), not the default |
| Browser sessions | Tool exists but returns `BROWSER_UNAVAILABLE` unless `BROWSER_DRIVER` is configured; **no browser driver is shipped** |

Evaluation contract and contract smoke check: `python3 benchmarks/run_benchmark.py --out /tmp/aegis-benchmark.json` validates the result schema and evidence for the local lab fixture only; see [docs/EVALUATION.md](docs/EVALUATION.md). It is a contract smoke test, not an effectiveness benchmark. No public benchmark results, comparative runs, or XBOW scores exist yet.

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

# 3. Start the control plane (applies migrations/0001_init.sql)
AEGIS_DATABASE_URL='postgresql://aegis:password@127.0.0.1:5432/aegis' \
AEGIS_LISTEN_ADDR='127.0.0.1:8080' \
AEGIS_RUNS_DIR="$PWD/runs" AEGIS_CONSOLE_DIR="$PWD/console/dist" \
AEGIS_BOOTSTRAP_ADMIN_USER='admin' AEGIS_BOOTSTRAP_ADMIN_PASSWORD='change-this-now-123' \
/tmp/aegis-controlplane

# 4. Start a worker (holds the operator key; the control plane never does)
python3 -m aegis worker --dsn 'postgresql://aegis:password@127.0.0.1:5432/aegis' \
  --key aegis.key --out-root runs --poll-interval 1
```

Open `http://127.0.0.1:8080/` and log in. The console has Dashboard, Runs (with a New run form), Findings (lifecycle actions, remediation, retest), Approvals/Actions, Agent tree/exploration graph, Coverage, Remediations, and an admin Users & tokens view. API docs are in [schemas/openapi.yaml](schemas/openapi.yaml); GraphQL is read-only at `POST /api/v1/graphql`; SSE is `GET /api/v1/events/stream` (Bearer token or `?token=` for EventSource, with `Last-Event-ID` replay).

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
| `evidence verify --bundle DIR [--key K] [--decrypt-to DIR]` | Verify an evidence bundle offline; handles HMAC/Ed25519 signatures and encrypted bundles |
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
| `worker --dsn DSN --key KEY --out-root DIR [--evidence-root DIR] [--once] [--encrypt-evidence]` | Control-plane queue worker (run/resume/transition/approve/remediate/retest jobs; leases + reclaim) |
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
- `evidence-store/` — content-addressed evidence. Raw files may contain secrets; use redacted copies. With `--encrypt-evidence`, files are ChaCha20-Poly1305 ciphertext (`AEGIS1` magic) under a key derived from the operator key; metadata is not encrypted.

## Security notes and limits

- **Keys:** operator key files are mode `0600`; `load_signing_key` rejects group/other permissions. Ed25519 keys are JSON (`scheme`, `private_key`, `public_key`) and HMAC keys stay hex text. Ed25519 and ChaCha20-Poly1305 are pure-Python implementations in `aegis/crypto.py`, verified against RFC 8032/8439 vectors; they are **not constant-time or side-channel hardened** — use a vetted native library for high-assurance deployments.
- **Signing scope:** RoE, approvals and evidence-bundle signatures use Ed25519 (new default) or HMAC-SHA256. Approvals bind tenant, engagement, action hash, RoE revision and strength; they are single-use (atomic conditional update on PostgreSQL) and expire. R3 requires `strong`.
- **OS sandbox:** R2/R3 tools (`terminal.session`, `python.session`, `browser.session`, `proof.lab_demo`) and remediation tests run in Linux user/mount/PID/network/IPC/UTS namespaces via `unshare`, with a minimal chroot, read-only work copy, no host network, rlimits, timeout and cleanup. If namespaces are unavailable the sandbox **fails closed** (`allow_insecure` is a library-only opt-in labeled `rlimit-only`). It shares the host kernel and has no seccomp; kernel exploits remain a residual risk. **R0/R1 tools still run in-process.**
- **Browser sessions:** `browser.session` needs an external `BROWSER_DRIVER` implementing the JSON protocol in `aegis/sessions.py`; none is shipped, so the tool honestly returns `BROWSER_UNAVAILABLE`.
- **R3 lab proof:** only for loopback targets, only for the lab fixture pinned by `LAB_APP_SHA256` + marker `AegisVulnLab/0.1`, and only with two distinct proof actions and actors, two strong approvals, signed. Editing the lab app requires updating the pinned hash. No real-data or destructive proof exists.
- **LLM gateway:** built-in agents never call a model. `plan --llm` and `triage --llm` use configured providers. The signed RoE `external_model_content` policy is enforced: `redacted` allows external providers with mandatory redaction, `none` refuses external providers (local Ollama may run, still redacted), any other value refuses all providers. LLM output is untrusted, fenced, schema-checked and never changes authoritative state.
- **Memory and Neo4j:** memory is advisory (never creates findings/approvals/assets), redacted, and strictly tenant-filtered. `graph sync` uses `AEGIS_NEO4J_*` environment variables and requires HTTPS for non-loopback URLs. The Neo4j adapter and GitHub draft-PR flow were tested against loopback fakes, not live services.
- **Control plane:** scrypt password hashes, hashed session/API tokens, RBAC on every `/api/v1` route, login rate limiting, JSON body limits, security headers, request IDs, redacted logs, and no operator key in the control plane (approvals are signed by the worker). Token scopes can only reduce a role, and `tenant:<id>` token scopes are **admin-only**; non-admins mint tokens for their own tenant only. Session tokens in SSE `?token=` can appear in proxy logs; prefer the Authorization header where possible. `/metrics` is unauthenticated aggregate data (protect the listener). The deployment is single-tenant `default`; tenant columns and filters exist and are tested, but hosting multiple customers on one deployment needs a separate review. Job leases/reclaim/retry exist but have no fencing token: a late-finishing worker can overwrite a reclaimed attempt.
- **Deployment:** Dockerfiles, Compose, Kubernetes manifests and observability configs are starting points only; nothing was built or deployed here. Manifests set non-root, read-only root FS, dropped capabilities, seccomp RuntimeDefault, default-deny NetworkPolicy and resource limits. TLS is not configured; terminate it at an ingress.
- **Encryption at rest:** opt-in for evidence. Metadata, reports and stores remain plaintext (owner-only permissions). Key rotation and retention jobs are not implemented.
- **Baselines:** only `FALSE_POSITIVE`/`ACCEPTED_RISK` findings with a trusted dedup key can be baselined; never matched by title. A signed baseline is verified on `run`; an unsigned baseline is accepted as an explicit operator file and documented as unsigned.
- **Scope:** host/CIDR/repo level only; **no port scope**. HTTP observation is GET/HEAD only with pinned IPs, manual redirect re-checks and TLS verification. Active probe and proof demo are bounded and loopback/lab constrained.
- **Not claimed:** autonomous exploitation, guaranteed findings, enterprise-grade isolation, tamper-proof storage, or live verification of cloud providers/GitHub/Neo4j/Docker/Kubernetes in this VM.

More detail: [docs/ARCHITECTURE_V1.md](docs/ARCHITECTURE_V1.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), [docs/PRODUCT_CHARTER.md](docs/PRODUCT_CHARTER.md), [docs/PROVENANCE.md](docs/PROVENANCE.md), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [docs/adr/](docs/adr/), [docs/reviews/](docs/reviews/), [deploy/README.md](deploy/README.md), [console/README.md](console/README.md), [skills/README.md](skills/README.md), [examples/README.md](examples/README.md).

## Optional adapters and how to use them

- **LLM specialists:** `python3 -m aegis plan --llm` (OPPLAN proposal), `python3 -m aegis triage --llm` (finding explanation). Configure `AEGIS_PROVIDER_HIGH/MID/LOW` plus `OPENAI_API_KEY`/`ANTHROPIC_API_KEY`/`OLLAMA_MODEL` (see `aegis/gateway.py:gateway_from_env`). Without providers the commands exit `6`. `PatchSpecialist` is available as a library helper, not wired into the deterministic remediation worker.
- **Semantic memory:** `aegis memory add/search` (SQLite default; `--store-dsn` with `psycopg` for pgvector `memories` table). `PgVectorMemoryStore` is the library class.
- **Neo4j:** `AEGIS_NEO4J_URL=https://... aegis graph sync ...`; without it the command exits `6`. `GraphRepository` JSON export works offline.
- **OTLP telemetry:** set `OTEL_EXPORTER_OTLP_ENDPOINT` (and optional `OTEL_EXPORTER_OTLP_HEADERS`) for the CLI/worker; spans and metrics are redacted and truncated. Disabled by default. The **Go control plane exports Prometheus `/metrics` and request logs, not OTLP spans**; use the collector/prometheus config in `deploy/observability/`.
- **Skill packs:** `skills/examples/aegis-baseline/` is an unsigned template; `python3 scripts/sign_example_skill.py --out /tmp/aegis-skill --key /tmp/publisher.key` signs a copy and writes `*.publisher.pub`/`*.trusted_keys.json` next to it for `aegis skill verify --trust-file`. Skills are data only and cannot change scope, approvals or tool sets.
- **MCP client:** `aegis.mcp.MCPClient` / `MCPToolAdapter` wrap external MCP stdio servers as R2/R3 tools; the built-in MCP server is `aegis mcp serve`.

## Tests

```bash
# Python (stdlib; PostgreSQL tests skip cleanly)
python3 -m unittest discover -s tests -t .

# PostgreSQL 16 + pgvector tests (test venv has pgserver + psycopg)
.tools/venv/bin/python -m unittest tests.test_pgstore tests.test_outbox tests.test_memory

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

# Deployment manifest structure
python3 -m unittest tests.test_deploy_manifests
```

Tests never touch the internet; HTTP providers, GitHub and Neo4j are exercised against loopback fakes. `.tools/` is a local toolchain/venv directory and is git-ignored.

## Layout

```text
aegis/              Python package (core, crypto, sandbox, tools, remediation, forge, retest,
                    providers, gateway, specialists, memory, graph, pgstore, outbox, worker, cli)
controlplane/       Go REST/SSE/GraphQL control plane (pgx, scrypt, RBAC, jobs, static console)
console/            React + TypeScript + Vite operator console
migrations/         PostgreSQL schema (documents, events, outbox, jobs, users, sessions, memories)
labs/vulnerable_app Deliberately vulnerable loopback fixture (never deploy)
schemas/            OpenAPI 3.1 + JSON Schemas
skills/             Example unsigned skill-pack template (sign with scripts/sign_example_skill.py)
deploy/             Dockerfiles, Compose, Kubernetes manifests, observability configs
scripts/            Smoke tests and example skill signing
tests/              unittest suites (Python; Go tests live under controlplane/)
docs/               Charter, threat model, architecture + addendum, ADRs, provenance, review reports
roadmap-app/        Original AEGIS design brief (reference only)
```

## License and third-party components

Cerebrus is Apache License 2.0 (`LICENSE`). No upstream code was copied. Third-party components used by the Go control plane, console, optional worker persistence, container images and test tooling are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [docs/PROVENANCE.md](docs/PROVENANCE.md). See [docs/LICENSE_DECISION.md](docs/LICENSE_DECISION.md).
