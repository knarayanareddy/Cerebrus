# Wave 2 — Round 4 — Product & Provenance Critic

Date: 2026-12-30. Reviewer: fresh Product & Provenance Critic (did not implement or
fix Wave 2). Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06, checked against
`docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md` §3/§5/§6, `docs/review-process.md`, and
the round-1..3 records and fix records.

## Commands run

- `git status --short`; inspection of current tree, trackers, docs and scripts.
- `python3 -m unittest tests.test_release_artifacts tests.test_deploy_manifests tests.test_pin_drift`
  → `Ran 68 tests in 26.189s`, `OK (skipped=1)`, exit 0.
- Doc consistency greps for stale scope/sandbox/fencing claims, test counts
  (`886`, `884`, `870`, `750`), overclaim phrases, angle-bracket placeholders and
  seccomp/rootless callers (only `aegis/sandbox.py` and its tests; no CLI, worker
  or scan caller).

## 1. Round-3 finding verification

| ID | Status | Evidence |
|---|---|---|
| SEC3-1 / round-3 fixes | **Resolved** | Round-3 fix record (`docs/reviews/v2-wave-2-round-3-fixes.md`) records the `_write_outputs` lease-check fix, `_denied()` lease check, `_safe_release_path` containment and the new regression test; all round-3 targeted and full suites pass. |
| Product L-1 (trackers) | **Resolved** | `docs/ROADMAP_V2.md:362-373` and `docs/EXPERTS_V2.md:82` now say Wave 2 is in re-review at round 4 after rounds 1–3 fixes, cite `v2-wave-2-round-3-*`, state 886 Python tests (12 skipped), and contain the explicit **V2-06 cap** (locally verified vs CI-only/unverified vs real-host drills) without marking V2-06 fully done. |
| Product L-2 (template placeholders) | **Resolved** | `docs/releases/TEMPLATE.md:13` now says "save the published public key as `release.pub.json`, then run `python3 scripts/build_release.py --verify ./release-dir --public-key release.pub.json`" with prose to substitute the downloaded directory. No angle-bracket placeholder in the template. |
| Product L-3 (deploy README limitations) | **Resolved** | `deploy/README.md:167` now says backup/restore procedures and the local `aegis evidence rekey` helper exist, while backup/restore drills, automatic retention/deletion jobs and real-host key-rotation drills are not included/executed here, and references `docs/RELEASE.md` and the V2-06 cap. |
| Product L-4 (README public-key note) | **Resolved** | `README.md:296-298` adds the comment "save the published public key from release notes/repo as release.pub.json first" directly before the verify command. |
| PR2-01..PR2-06 | **Resolved** | Re-checked: real tarball name `cerebrus-aegis-v1.0.0.tar.gz`, console build before E2E, library-only seccomp/rootless wording, backup table (`api_tokens`, `job_side_effects`, `outbox_deliveries`), secret mapping (`AEGIS_LIVE_GITHUB_TOKEN`, `AEGIS_LIVE_NEO4J_URI`), and version grammar `^v\d+\.\d+\.\d+(?:-rc\.\d+)?$` in docs, scripts and workflow all match. |
| PR2-07 | **Resolved** | The V2-06 cap is now in both trackers and in `docs/RELEASE.md:16-24`. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation / honesty | 9/10 | README, threat model, charter and upstream matrix match the code; unverified items and caps are labeled; 886 tests / 12 skipped is documented and matches the suite. |
| Release engineering and artifacts | 9/10 | Trusted-key verification, unsigned fail-closed, tracked-only tarballs, path containment, pinned version grammar, SBOM graph, checksums and release-notes template agree with code and tests. |
| CI and deployment docs | 9/10 | Compose console build, migration shipping, postgres fence tests, native crypto and E2E jobs are wired and statically checked; all are labeled unverified until CI runs. |
| Console E2E and API contract | 8/10 | Standalone E2E package, fake control plane and required scenarios/viewports are present and referenced consistently; no browser run here. |
| Onboarding and docs consistency | 9/10 | README Tests block runs as written after creating `release.pub.json` and building the console; commands and paths match script naming. |
| Provenance and SBOM accuracy | 9/10 | Scoped purls, dependency graph, container source, checksum coverage and version policy are aligned and tested. |
| Trackers | 9/10 | Wave 2 status, latest records, test count and V2-06 cap are explicit and honest; Wave 2 should be marked closed only after this round's verdicts are recorded. |

## 3. Findings

No Blocker, High or Medium findings remain.

### N-1 (Low, optional) — One historical placeholder remains in the README Quickstart

- File: `README.md:102` (`--source-root out/fix/<worktree-dir>`).
- Evidence: this path placeholder is preceded by "the remediation worktree directory
  printed by the previous command"; it is not part of the new release/E2E block and
  is not a trust or provenance defect.
- Required fix: optional wording change to a concrete example if desired; not
  blocking.

### N-2 (Low, optional) — Wave-close wording

- Files: `README.md:5`, `docs/ROADMAP_V2.md:362`, `docs/EXPERTS_V2.md:82`.
- Evidence: the trackers currently say "in re-review at round 4"; that is accurate
  for this round. After all three critics report, the orchestrator should mark Wave 2
  closed (with the V2-06 cap) and update the README "under critic review" sentence.
- Required fix: orchestrator update after this round; no code change needed.

## 4. What was NOT verified here

- **Docker image builds, Compose smoke, kind/Kubernetes deployment**: no Docker,
  kind or cluster here; only static deploy/release tests ran.
- **Playwright browser E2E**: no browser or `tests/e2e/node_modules` here; specs,
  config, fake server and console references checked by reading and static tests only.
- **GitHub Actions runs**: workflows read and statically validated; none ran here.
  Release signing secret handling and attestation were not executed.
- **Live adapters** (OpenAI, Anthropic, GitHub, Neo4j): no credentials; not run.
- **PostgreSQL live execution** of `migrations/0002_job_fence.sql` and fencing/
  side-effect/receipt SQL: skipped locally (no server/`psycopg`).
- **Native `cryptography` backend**: package absent; parity tests skip here (CI
  installs pinned `cryptography==44.0.0`).
- **Console `npm ci` / typecheck / unit tests / build**: `console/node_modules`
  absent; not run here.
- **Upgrade/rollback/backup/restore drills**: documented, not executed against a
  running stack.
- Full Python suite was not re-run in this round; the documented `886 tests
  (12 skipped)` matches the round-3 full-suite run and the 68 targeted tests here
  passed.

## 5. Verdict

**NO FURTHER REQUIRED CHANGES**

All Blocker, High and Medium product/provenance findings from rounds 1–3 are
resolved, and the round-3 low notes are addressed. Optional low notes N-1 and N-2
remain. Wave 2 / V2-06 stay capped: CI-only and real-host checks must run and be
recorded before V2-06 is called done.
