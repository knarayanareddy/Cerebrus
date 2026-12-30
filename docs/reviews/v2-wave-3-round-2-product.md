# v2 Wave 3 — Round 2 — Product & Provenance Critic

- Scope: Wave 3 (V2-07, V2-08, V2-09, V2-10), uncommitted working tree on branch
  `freebuff/186f5358ba4d2835c4843a04`
- Date: 2026-12-30
- Reviewer: fresh Product & Provenance Critic (did not implement or fix this wave)
- Prior record: `docs/reviews/v2-wave-3-round-1-product.md`,
  `docs/reviews/v2-wave-3-round-1-fixes.md`
- Verdict: **CHANGES REQUIRED**

## Commands run

- `git status --short`, reads of `README.md`, `docs/ROADMAP_V2.md`,
  `docs/EXPERTS_V2.md`, `docs/THREAT_MODEL.md`, `docs/ARCHITECTURE_V2.md`,
  `docs/ARCHITECTURE_V1.md`, `docs/adr/0014-planner-state-models.md`,
  `deploy/README.md`, `deploy/docker/proxy/Dockerfile`,
  `deploy/docker/browser/Dockerfile`, `deploy/docker/tools/*.json`,
  `migrations/0003_planner.sql`, `aegis/models.py`, `aegis/findings.py`,
  `aegis/tool_manifests.py`, `aegis/api_intake.py`, `aegis/proof_harnesses.py`,
  `deploy/docker/proxy/proxy_entry.py`, `AGENTS.md`.
- `grep` checks for stale claims (`not started`, `886`, `no browser driver`,
  `none is shipped`, `hardened`/`Hardened`, `MITM`, `oob_canary`, `frontier`,
  `memory-on`), ADR/collection names, `version_flag`, and Wave 3 API names.
- Targeted tests: `/opt/homebrew/bin/python3.13 -m unittest tests.test_tool_manifests
  tests.test_proxy tests.test_browser` → `Ran 34 tests`, `OK`.
- Deploy tests: `/opt/homebrew/bin/python3.13 -m unittest tests.test_deploy_manifests`
  → `Ran 24 tests`, `OK (skipped=1)`.
- Full suite: `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .` →
  `Ran 989 tests in 62.229s`, `OK (skipped=32)`, exit 0. (Default `python3` here is
  3.9 and cannot import the package, so Homebrew Python 3.13 was used.)

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation and honest labels | 7/10 | Wave 3 status, caps and unverified labels are mostly accurate; two README/contract strings still contradict the draft browser manifest and the no-"hardened" rule. |
| ADR / models contract consistency | 8/10 | ADR-0014 now matches `intent_executions`/`intents` and the real memory constants; one small typed-table wording drift remains. |
| Deployment manifests and migration path | 8/10 | Both new Dockerfiles now build from repo root, `deploy/README.md` lists them and proxy env vars, static COPY tests pass; images unbuilt here. |
| README / roadmap / tracker accuracy | 7/10 | README counts (989/32), migration list, Wave 3 status tracker and roadmap caps are updated; browser-driver wording still inconsistent and the loop-summary link is not written yet. |
| Developer onboarding and usability | 8/10 | Wave 3 library/worker entry points are documented and names match code; no new CLI flag is stated clearly. |
| Roadmap scope and provenance completeness | 8/10 | V2-09 benchmark cap and V2-10 delivered scope/caps are recorded; the V2-10 plan paragraph still reads as original wish-list, and AGENTS.md proof rule is stale. |

## 2. Round-1 finding disposition

| ID | Status | Evidence |
|---|---|---|
| PROD-1 (High) | Fixed for status/counts/migration/tracker; one leftover noted in PROD2-1 | `README.md:7` Wave 3 status; `README.md:27` 989 tests / 32 skipped; `README.md:175` migrations `0001_init.sql, 0002_job_fence.sql, 0003_planner.sql`; `docs/ROADMAP_V2.md:378-396` Wave 3 status and caps; `docs/EXPERTS_V2.md:83` tracker row. Full suite rerun here: 989 OK, skipped=32. |
| PROD-2 (High) | Fixed | `aegis/tool_manifests.py:179-202` sandboxed version probe and `TOOL_VERSION_MISMATCH`; `version_flag` present in all four `deploy/docker/tools/*.json`; `tests/test_tool_manifests.py` passes (34 targeted tests OK). |
| PROD-3 (Medium) | Fixed | `deploy/docker/proxy/Dockerfile:17-18` and `deploy/docker/browser/Dockerfile:22` copy repo-root paths; `deploy/README.md:13-15,38-49` lists components, build commands and proxy env vars; static COPY tests pass. |
| PROD-4 (Medium) | Partially fixed; leftover Mediums PROD2-1/PROD2-2 | `deploy/docker/browser/Dockerfile:1-5` drops "Hardened" and `--no-sandbox`, pins `playwright==1.49.0` + Chromium; fail-closed exit 3 remains. `README.md:13` still says no driver is shipped and `README.md:246` / `docs/ARCHITECTURE_V2.md:121` still say "hardened". |
| PROD-5 (Medium) | Fixed | `deploy/docker/proxy/proxy_entry.py:18-52` requires scope/store/evidence/tenant/engagement env vars, builds `Store` + `EvidenceStore` and fails closed; `tests/test_proxy.py` entrypoint tests pass. |
| PROD-6 (Medium) | Fixed in wave status/caps; Low note PROD2-L2 on plan wording | `docs/ROADMAP_V2.md:378-396` describes forward proxy refusing `CONNECT`, session persistence, and caps (no MITM, no PTY/tmux containers, no operator take-over); `README.md:15,17,19` matches. |
| PROD-7 (Medium) | Fixed | `docs/THREAT_MODEL.md:71-77` rows 23–29 cover planner/facts, embedding/memory, recording proxy, browser driver, proof harnesses, manifest tools and migration/deploy drift, plus row 5 update. |
| PROD-8 (Medium) | Fixed | `docs/ROADMAP_V2.md:215-217,395` records the V2-09 memory-on/off benchmark cap and that memory stays optional; `docs/ARCHITECTURE_V2.md:147-148` repeats it. |
| PROD-9 (Medium) | Fixed | `README.md:215-222` documents engine keyword/worker payload, `RecordingProxy`, `register_manifest_tools`, `parse_api_spec`/`register_api_intake_tool`, `register_proof_harness_tools`, `SessionManager.history`; names verified in code (`aegis/api_intake.py:32,210`, `aegis/proof_harnesses.py:276`, `aegis/sessions.py:506`, `aegis/tool_manifests.py:287`). States CLI/default scan unchanged. |
| PROD-10 (Low) | Fixed | `aegis/models.py:975` has `intent_executions` and no `frontier` collection; `docs/adr/0014-planner-state-models.md:36-47` describes `intents` + `intent_executions` and names `EMBEDDING_DIM`/`DEFAULT_EMBEDDING_MODEL`/`DEFAULT_EMBEDDING_VERSION` in `aegis/memory.py`. |
| PROD-11 (Low) | Fixed | `docs/ARCHITECTURE_V1.md:5-7` points to `docs/ARCHITECTURE_V2.md` and ADR-0014. |

## 3. Findings

### PROD2-1 — Medium — README still says no browser driver is shipped

- File:line: `README.md:13` ("`browser.session` (needs an external `BROWSER_DRIVER`; none is shipped, so it returns `BROWSER_UNAVAILABLE`)").
- Evidence: the same README at `:15` ("A draft browser driver container manifest exists under `deploy/docker/browser/`"), `:42` ("a **draft container manifest** exists ... but was not built or run here") and `:246` contradicts `:13`; PROD-1/PROD-4 acceptance required "README no longer says 'no browser driver is shipped' without qualification".
- Why it matters: A reader of the main capability list is told no driver artifact exists while other sections say a draft container manifest exists. This is a factual contradiction and leaves the round-1 High/Medium docs finding open.
- Required fix: Replace "none is shipped" in `README.md:13` with the qualified wording used elsewhere (for example: "a draft container manifest exists under `deploy/docker/browser/` but is unbuilt/unverified; without a configured driver the tool returns `BROWSER_UNAVAILABLE`").
- Acceptance check: `grep -n "none is shipped\|no browser driver" README.md` returns no unqualified claim, and `:13`, `:15`, `:19`, `:42`, `:246` use the same draft/unverified wording.

### PROD2-2 — Medium — "hardened" browser-driver claim remains in README and the binding contract

- File:line: `README.md:246` ("A draft hardened container manifest exists"); `docs/ARCHITECTURE_V2.md:121` ("Hardened browser driver container manifest (Dockerfile)"); contrast `deploy/docker/browser/Dockerfile:1-5` ("Draft browser driver image manifest ... not a claim of hardened runtime posture: Chromium runs without --no-sandbox, so the container runtime must provide ... isolation").
- Evidence: direct text mismatch; PROD-4 required dropping the "hardened" claim until the image is tested and building with pinned Playwright/Chromium.
- Why it matters: The binding Wave 3 contract and the README still assert a hardening posture that the Dockerfile itself explicitly disclaims and that was not tested here (image unbuilt). This violates the honesty rule and AGENTS.md rule 11.
- Required fix: Change `README.md:246` to "draft browser driver container manifest" and `docs/ARCHITECTURE_V2.md:121` to "Draft browser driver container manifest (Dockerfile)" with a short note that the container runtime must supply seccomp/user-namespace isolation and the image is unbuilt/unverified here.
- Acceptance check: `grep -rn "hardened" README.md docs/ARCHITECTURE_V2.md docs/ROADMAP_V2.md deploy/README.md deploy/docker/browser/Dockerfile` shows only negated disclaimers (for example "not a claim of hardened runtime posture"), and the wording matches the Dockerfile.

### PROD2-3 — Medium — AGENTS.md trusted proof rule is stale after `proof.harness` allowlist change

- File:line: `AGENTS.md:13` (rule 4: "`IMPACT_DEMONSTRATED` (`record_proof`) is checked in the trusted layer: two distinct `proof.lab_demo` actions and actors, valid evidence, ..."); contrast `aegis/findings.py:59` (`PROOF_TOOLS = frozenset({"proof.lab_demo", "proof.harness"})`) and `:781` (`if str(source.get("tool") or "") in PROOF_TOOLS:`), confirmed by `docs/reviews/v2-wave-3-round-1-fixes.md` row A-2.
- Evidence: code search output; the code now accepts both trusted proof tools under the same two-action/two-actor/rule/asset/finding/cleanup checks, but the repository instruction file still names only `proof.lab_demo`.
- Why it matters: `AGENTS.md` is the binding rule for coding agents and reviewers (and is referenced by this review process). A stale trust-boundary rule invites either accidental weakening or mistaken rejection of valid `proof.harness` artifacts, and the docs no longer describe the actual trusted allowlist.
- Required fix: Update `AGENTS.md` rule 4 to state that `record_proof` accepts only the trusted proof tools (`proof.lab_demo` and `proof.harness`) with two distinct proof actions and actors, valid evidence, `impact_demonstrated: true`, `cleanup: sandbox_destroyed`, and matching rule/asset/finding; keep the "never weaken this in trusted code" sentence. Also update the README "R3 lab proof" paragraph if it implies only `proof.lab_demo` (it already mentions the Wave 3 harness in the Wave 3 additions section).
- Acceptance check: `grep -n "proof.lab_demo" AGENTS.md` lists both `proof.lab_demo` and `proof.harness`, matching `aegis/findings.py:59`, with no weakened checks described.

## 4. Low notes (optional; not blocking)

- **PROD2-L1 — Pending loop-summary link.** `README.md:5` and `docs/ROADMAP_V2.md:395` link `docs/reviews/v2-wave-3-loop-summary.md`, which does not exist yet (only round-1 records are present). Write the summary before merge/closure so the link resolves.
- **PROD2-L2 — V2-10 plan paragraph still uses original wish-list wording.** `docs/ROADMAP_V2.md:221-230` still says "recording MITM egress proxy", "hardened Playwright/Chromium driver", "persistent PTY/tmux sessions" and "operator take-over". The Wave 3 status paragraph at `:378-396` correctly records delivered scope and caps, and PROD-6 required that status/summary; consider a one-line "Delivered in Wave 3 as ..." note near `:221` so a reader of the phase text does not stop at the original plan.
- **PROD2-L3 — ADR typed-table wording.** `docs/adr/0014-planner-state-models.md:46-49` says `migrations/0003_planner.sql` adds equivalent typed tables for the new collections; `migrations/0003_planner.sql` has typed tables for `planner_goals`, `planner_intents`, `planner_facts`, `planner_evidence_links`, `asset_anchors`, `embedding_versions`, `proxy_receipts`, `browser_events` and ALTERs `memories` (`:5-145`) but no `intent_executions` table (PgStore writes generic `documents` rows via `aegis/pgstore.py:341-373`). Add the table or clarify the ADR wording. PostgreSQL execution remains unverified here.

## 5. What was NOT verified

- **Docker / Compose / Kubernetes:** No Docker daemon or cluster here. `deploy/docker/proxy/Dockerfile` and `deploy/docker/browser/Dockerfile` were checked statically and by COPY-path tests only; neither image was built or run, so the pinned Playwright/Chromium install, runtime isolation flags and proxy entrypoint behavior are unverified.
- **PostgreSQL 16 + pgvector:** No server or `psycopg`; `migrations/0003_planner.sql` and `PgVectorMemoryStore` parity tests were not executed (skipped). ADR/PG compatibility is checked by reading only.
- **Live providers and services:** OpenAI/Ollama embeddings, Neo4j, GitHub and any remote host were not called; only loopback fakes exist.
- **Real browser and external tools:** No Chromium/Playwright, `nuclei`, `sqlmap`, `semgrep` or `nmap` binary here. Manifest wrappers and version probing were tested with mocks/fakes only.
- **CI / release / console:** GitHub Actions runs, image builds, Compose smoke, kind checks and console builds/click-through were not run here (`console/node_modules` absent).

## 6. Final verdict

**CHANGES REQUIRED**

Fix the three Medium findings (PROD2-1, PROD2-2, PROD2-3) and resolve or explicitly record the Low notes, then request a fresh round-3 product review. All High findings from round 1 (PROD-1, PROD-2) are fixed; PROD-4 is only partially fixed because of PROD2-1/PROD2-2.
