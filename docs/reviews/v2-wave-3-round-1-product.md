# v2 Wave 3 — Round 1 — Product & Provenance Critic

- Scope: Wave 3 (V2-07, V2-08, V2-09, V2-10), uncommitted working tree
- Date: 2026-12-30
- Reviewer: fresh Product & Provenance Critic (did not implement this wave)
- Verdict: **CHANGES REQUIRED**

## Commands run

- `git status --short`, `git diff --stat`, `git diff aegis/models.py`,
  `git diff aegis/sessions.py`, reads of `aegis/planner.py`, `aegis/frontier.py`,
  `aegis/proxy.py`, `aegis/tool_manifests.py`, `aegis/api_intake.py`,
  `aegis/proof_harnesses.py`, `migrations/0003_planner.sql`,
  `deploy/docker/{browser,proxy,tools}/**`, `docs/ARCHITECTURE_V2.md`,
  `docs/adr/0014-planner-state-models.md`, `README.md`, `docs/ROADMAP_V2.md`,
  `docs/EXPERTS_V2.md`, `docs/THREAT_MODEL.md`, `deploy/README.md`,
  `deploy/docker/controlplane.Dockerfile`.
- Targeted tests: `/opt/homebrew/bin/python3.13 -m unittest tests.test_tool_manifests tests.test_proxy tests.test_browser`
  → `Ran 24 tests`, `OK`.
- Import check: `/opt/homebrew/bin/python3.13 -c "import aegis.planner, aegis.frontier, aegis.proxy, aegis.tool_manifests, aegis.api_intake, aegis.proof_harnesses, aegis.sessions; print('imports ok')"`
  → `imports ok`.
- Orchestrator full suite observed in this session: `Ran 969 tests`, `OK (skipped=32)`.
- `default python3` here is 3.9 and cannot import the package (`aegis/roe.py` uses
  PEP 604 syntax); tests were run with Homebrew Python 3.13.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation and honest labels | 5/10 | New code labels unverified states well, but README, roadmap and tracker still say Wave 3 is not started and list Wave 3 features as not built. |
| ADR / models contract consistency | 8/10 | ADR-0014 covers the additive `aegis/models.py` change (events, collections, dataclasses, constants); two small ADR/code mismatches noted below. |
| Deployment manifests and migration path | 5/10 | Control-plane image copies all of `migrations/` (so `0003_planner.sql` is included), but the new proxy image cannot build with one context, the browser image ships no browser, and `deploy/README.md` does not mention either. |
| README / roadmap / tracker accuracy | 4/10 | `README.md`, `docs/ROADMAP_V2.md:374` and `docs/EXPERTS_V2.md:83` are stale for Wave 3. |
| Developer onboarding and usability of new features | 5/10 | New modules import and have tests, but no documented usage or CLI entry point exists for the proxy, manifest tools, API intake, proof harnesses or autonomous engine. |
| Roadmap scope and provenance completeness | 6/10 | V2-07/V2-08/V2-09 core is present; V2-10 is partial (no MITM, no PTY/tmux, no operator take-over), and the V2-09 memory benchmark acceptance check has no record. |

## 2. Findings

### PROD-1 — High — README, roadmap and expert tracker contradict the Wave 3 code
- Evidence: `README.md:5` says "Waves 3–4 are not started"; `README.md:15` lists
  "An autonomous LLM planner–worker loop, a recording MITM proxy and shipped
  Playwright driver, persistent PTY/tmux sessions, real security tools ... general
  dynamic proof ... real semantic embeddings and an active dual graph" as
  "(c) Roadmap — not built"; `README.md:13`, `:17`, `:40`, `:243` say no browser
  driver is shipped; `README.md:27` records 886 tests / 12 skipped (current suite:
  969 tests / 32 skipped); `README.md:151` says the control plane applies
  `0001_init.sql, 0002_job_fence.sql` only; `docs/ROADMAP_V2.md:374` says
  "Wave 3 ... not started"; `docs/EXPERTS_V2.md:83` says "Not started".
- Why it matters: A reader of the project's main claim and trackers gets a false
  picture of what exists. This violates the repo honesty rule and makes Wave 3
  look unimplemented after merge.
- Required fix: Update `README.md`, `docs/ROADMAP_V2.md` and `docs/EXPERTS_V2.md`
  to record Wave 3 status, the ADR, the new modules and entry points, the new
  migration `0003_planner.sql`, current test counts, and explicit unverified labels
  for Docker, PostgreSQL/pgvector, live providers, browser container, external
  tools and CI. Keep the "not production ready / not better than all four" wording.
- Acceptance check: `grep -n "not started\|886\|no browser driver is shipped" README.md docs/ROADMAP_V2.md docs/EXPERTS_V2.md`
  shows only intended residual history (Wave 4), and the counts/claims match the
  rerun suite and file list.

### PROD-2 — High — "Pinned" tool versions are not verified at runtime
- Evidence: `aegis/tool_manifests.py:145-147` (`_target_guard`) checks only
  `_which(spec["binary"])`; `aegis/tool_manifests.py:200` returns
  `"pinned_version": spec["pinned_version"]` as output. `deploy/docker/tools/*.json`
  and the manifest descriptions call these "pinned_version" / "Pinned version".
- Why it matters: If any version of `nuclei`, `sqlmap`, `semgrep` or `nmap` is on
  `PATH`, the wrapper runs it and records the manifest's expected version as if it
  were the executed version. The "versioned manifest tools" claim is not backed by
  a runtime check.
- Required fix: Either verify the binary version (for example run the tool's
  version flag in the same sandbox constraint and compare with `pinned_version`,
  failing closed with `TOOL_VERSION_MISMATCH`), or relabel the field honestly as
  "expected version" and document that it is not enforced. Add a test for the
  chosen behavior.
- Acceptance check: Unit test with a fake binary reporting a different version
  either raises `TOOL_VERSION_MISMATCH` or the docs/tests explicitly state that
  only binary presence is checked and version is not enforced.

### PROD-3 — Medium — Proxy Dockerfile cannot build with any single context, and no build path is documented
- Evidence: `deploy/docker/proxy/Dockerfile:15-16` does
  `COPY --chown=aegis:aegis proxy_entry.py /opt/aegis/proxy_entry.py` and
  `COPY --chown=aegis:aegis aegis /opt/aegis/aegis`. With build context
  `deploy/docker/proxy`, the `aegis/` directory does not exist; with repo-root
  context, `proxy_entry.py` is not at the root. `deploy/README.md` has no proxy or
  browser image row, and no Compose/CI file references the new Dockerfiles
  (`grep -rn "browser\|proxy" deploy/*.yml deploy/k8s .github/workflows` finds only
  nginx/ingress comments).
- Why it matters: The sidecar manifest cannot be built as written, and an operator
  has no documented build command or context.
- Required fix: Make both new Dockerfiles buildable from one documented context
  (for example repo root: `COPY aegis/ ...` and
  `COPY deploy/docker/proxy/proxy_entry.py ...`, with `docker build -f deploy/docker/proxy/Dockerfile .`),
  add rows/commands to `deploy/README.md`, and add a static deploy test for the
  COPY paths. Keep the "not built here" label.
- Acceptance check: Static test asserts every `COPY` source in both new
  Dockerfiles exists relative to the documented context; `deploy/README.md` lists
  the build commands and labels them unverified.

### PROD-4 — Medium — Browser image manifest is non-functional and "hardened" is unsupported
- Evidence: `deploy/docker/browser/Dockerfile:18-19` comments out the Playwright
  and Chromium install, so `deploy/docker/browser/browser_driver.py:33-35` always
  returns `{"error": "playwright is not installed in this image"}` (exit 3) from
  the built image. `browser_driver.py` launches Chromium with `--no-sandbox`
  (`:39-43`). The Dockerfile header calls it "Hardened". `README.md:13,17,40,243`
  still says no browser driver is shipped. Roadmap V2-10 promises optional live
  view and operator take-over; the driver only toggles `headless`.
- Why it matters: The image cannot perform a browser action, the "hardened" label
  is contradicted by `--no-sandbox`, and the README does not describe the partial
  driver manifest that now exists.
- Required fix: Either enable a pinned Playwright/Chromium install step and remove
  `--no-sandbox` (or document the container sandbox rationale honestly), or label
  the image as a draft manifest that is not runnable yet and drop the "hardened"
  claim until tested. Update `README.md` to state that a container manifest exists
  but is unbuilt/unverified and the default scan still fails closed without
  `BROWSER_DRIVER`. Record the missing operator take-over as a documented scope
  cap in the Wave 3 review/summary.
- Acceptance check: Docs and Dockerfile comments agree with `browser_driver.py`
  behavior; no "hardened" claim without justification; README no longer says "no
  browser driver is shipped" without qualification.

### PROD-5 — Medium — Proxy container mode records receipts only in memory
- Evidence: `deploy/docker/proxy/proxy_entry.py:21` constructs
  `RecordingProxy(guard, engagement_id=...)` without `store` or `evidence_store`
  and without `AEGIS_TENANT_ID`. `aegis/proxy.py:189-226` writes evidence and
  `proxy_receipts` only when those objects are supplied. V2-10 work text requires
  receipts written to `EvidenceStore` and the `proxy_receipts` collection.
- Why it matters: An operator running the sidecar gets request/response receipts
  only in process memory; after a crash or restart no receipt or evidence exists.
- Required fix: Let `proxy_entry.py` open/accept a store and evidence path (for
  example `AEGIS_STORE_PATH`, `AEGIS_EVIDENCE_DIR`, `AEGIS_TENANT_ID`) and pass
  them to `RecordingProxy`; fail closed when persistence is required but missing.
  Add a static or unit check that the entrypoint wires persistence. If a
  memory-only mode is intentional, document it as a cap.
- Acceptance check: Entrypoint code passes store/evidence/tenant; test or doc
  confirms receipts persist in container mode or explicitly records the cap.

### PROD-6 — Medium — Roadmap V2-10 wording overstates what the proxy and sessions do
- Evidence: `docs/ROADMAP_V2.md:220-230` promises a "recording MITM egress proxy
  sidecar" and "persistent PTY/tmux sessions in isolated containers" and
  "operator take-over". Implementation: `aegis/proxy.py:5-15` refuses `CONNECT`
  and is a plain/absolute-URI forward proxy with pinned TLS, not a MITM proxy;
  `git diff aegis/sessions.py` adds only `browser_events` recording and
  `SessionManager.history()` plus existing store-backed cursor/chunks; there is no
  PTY/tmux or container session code, and no operator take-over.
- Why it matters: Claimed capability in the roadmap does not match the delivered
  code; a reader may assume CONNECT interception and PTY/tmux sessions exist.
- Required fix: In `docs/ROADMAP_V2.md` Wave 3 status and the Wave 3 summary,
  describe the actual scope: recording forward proxy (CONNECT refused), session
  transcript persistence, browser event recording, and record explicit caps for
  MITM interception, PTY/tmux upgrade and operator take-over.
- Acceptance check: Roadmap/review text and `README.md` use the same terms as
  `aegis/proxy.py` and `aegis/sessions.py`; the caps are listed in residual risks.

### PROD-7 — Medium — Threat model has no Wave 3 surface entries
- Evidence: `docs/THREAT_MODEL.md` has no entries for planner/frontier/facts
  trust, embedding providers/remote embedding calls, memory cross-engagement
  recall, recording proxy receipts, browser driver, proof harnesses, or manifest
  external tools (`grep -n "planner\|frontier\|embedding\|proxy\|browser" docs/THREAT_MODEL.md`
  returns only pre-existing lines about `check_proxy_bind` and pre-existing
  browser/provider notes; no Wave 3 item).
- Why it matters: The threat model is the operator-facing security summary; a new
  proxy, fact store and embedding path change the attack surface and are not
  recorded there.
- Required fix: Add Wave 3 rows/notes to `docs/THREAT_MODEL.md` with the same
  trust boundaries as `docs/ARCHITECTURE_V2.md` and unverified labels for
  containers/providers/PostgreSQL.
- Acceptance check: Threat model lists the new surfaces and controls; docs
  cross-reference `docs/ARCHITECTURE_V2.md` and ADR-0014.

### PROD-8 — Medium — V2-09 memory-on/off benchmark acceptance check has no result or recorded cap
- Evidence: `docs/ROADMAP_V2.md:212-214` requires "A benchmark shows memory-on
  versus memory-off outcomes; if it shows no benefit, the feature stays optional."
  `grep -rn "memory" benchmarks docs/EVALUATION.md` finds no memory benchmark or
  comparison result, and no Wave 3 record says this check did not run.
- Why it matters: The roadmap item cannot be marked done without this check or an
  explicit cap; silently treating V2-09 as complete breaks the definition of done.
- Required fix: Either add the benchmark/result record or record an explicit cap
  in `docs/ROADMAP_V2.md`/Wave 3 review summary that the memory-on/off benchmark
  was not run here, and state that memory remains an optional adapter.
- Acceptance check: Roadmap status or review summary contains either a linked
  result or a clear cap with residual risk; no "done" claim without it.

### PROD-9 — Medium — Wave 3 APIs have no documented usage or CLI entry point
- Evidence: `README.md` Commands table and Optional adapters sections do not
  mention `AutonomousEngine`, `run_scan(..., engine="autonomous")` (runner
  keyword at `aegis/runner.py:747`, worker payload accepted at
  `aegis/worker.py:537-542`), `RecordingProxy`, `register_manifest_tools`,
  `parse_api_spec` / `register_api_intake_tool`, `register_proof_harness_tools`
  or `SessionManager.history()`. `aegis/cli.py` has no `engine` flag (`grep -n
  engine aegis/cli.py` returns nothing).
- Why it matters: Developers cannot discover how to run the new capabilities from
  a clean install, and the V2-10 acceptance check "works from a clean documented
  install" cannot be reviewed.
- Required fix: Document library usage for the new Wave 3 APIs (engine keyword and
  worker payload, proxy start example, opt-in manifest tool registration, API
  intake, proof harness registration, session history) in `README.md` and/or
  `docs/ARCHITECTURE_V2.md`, and state clearly that the default CLI/scan path
  does not change. If a CLI flag is not planned, say it is library/worker-only.
- Acceptance check: README/docs contain a copy-pasteable usage note for each new
  entry point and match the actual signature names.

### PROD-10 — Low — ADR-0014 lists a `frontier` collection that is not written, and references an "EMBEDDING_VERSIONING" rule without a matching constant
- Evidence: `docs/adr/0014-planner-state-models.md` (Decision 3) lists collection
  `frontier`; `aegis/frontier.py:124,133` writes and reads frontier intents in the
  existing `intents` collection, and no code writes a `frontier` collection (only
  the event type `frontier.updated` at `aegis/planner.py:613`). Decision 1 mentions
  "`EMBEDDING_VERSIONING` rule"; `aegis/models.py` has no such constant (the
  memory version constants live in `aegis/memory.py:26-27`).
- Why it matters: Small contract/implementation drift; a reader may look for the
  wrong collection or constant.
- Required fix: In ADR-0014 either say the `frontier` collection name is reserved
  and frontier state uses `intents`, or remove it; name the actual memory
  constants or remove the constant-like name.
- Acceptance check: ADR-0014 text matches `aegis/models.py`, `aegis/frontier.py`
  and `aegis/memory.py`.

### PROD-11 — Low — Binding v1 contract has no pointer to ARCHITECTURE_V2 / ADR-0014
- Evidence: `docs/ARCHITECTURE_V1.md` has no reference to `docs/ARCHITECTURE_V2.md`
  or ADR-0014 (`grep -n "ADR-0014\|ARCHITECTURE_V2" docs/ARCHITECTURE_V1.md`
  returns nothing), while `AGENTS.md` tells agents and readers to read
  `docs/ARCHITECTURE_V1.md` as the binding contract.
- Why it matters: A reader of the binding v1 contract will not find the Wave 3
  extension or the ADR that authorizes the `aegis/models.py` change.
- Required fix: Add a one-line cross-reference in `docs/ARCHITECTURE_V1.md` to
  `docs/ARCHITECTURE_V2.md` and `docs/adr/0014-planner-state-models.md`.
- Acceptance check: Cross-reference exists.

## 3. What was NOT verified

- **Docker / Compose / Kubernetes:** No Docker daemon or cluster here. Neither
  `deploy/docker/proxy` nor `deploy/docker/browser` was built or run; the proxy and
  browser container behavior, isolation and resource limits are unverified.
- **PostgreSQL 16 + pgvector:** No server or `psycopg` here. `migrations/0003_planner.sql`
  was checked by reading only; it was not executed, and the planner/proxy/PG
  tables have no live PostgreSQL test result here.
- **Live providers and services:** OpenAI/Ollama embedding providers, Neo4j,
  GitHub and any remote host were not tested; only loopback fakes exist.
- **Real browser and external tools:** No Chromium/Playwright, `nuclei`,
  `sqlmap`, `semgrep` or `nmap` binary here. Manifest wrappers were tested against
  mocks only; real tool behavior and output parsing are unverified.
- **CI / release:** GitHub Actions runs, image builds, Compose smoke and kind
  checks were not run in this VM.
- **Console:** No `console/node_modules` or browser click-through here.

## 4. Final verdict

**CHANGES REQUIRED**

Fix every High and Medium finding (PROD-1 through PROD-9) and the optional Lows,
then request a fresh round-2 product review.
