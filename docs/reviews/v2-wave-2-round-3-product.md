# Wave 2 — Round 3 — Product & Provenance Critic

Date: 2026-12-30. Reviewer: fresh Product & Provenance Critic (did not implement or
fix Wave 2). Scope: uncommitted Wave 2 work for V2-03, V2-04, V2-06, checked
against `docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md` §3/§6, `docs/review-process.md`,
and the round-2 records.

## Commands run

- `git status --short`; inspection of current tree and round-2 fixes.
- `python3 -m unittest discover -s tests -t .` → `Ran 884 tests in 122.542s`,
  `OK (skipped=12)`, exit 0.
- `python3 -m unittest tests.test_release_artifacts tests.test_deploy_manifests tests.test_pin_drift`
  → exit 0 (`tests.test_release_artifacts`: 37 tests OK; `tests.test_deploy_manifests`:
  24 tests OK, 1 skipped).
- Doc consistency greps for stale scope/sandbox/fencing claims, test counts,
  version regexes, secret names, tracker status, and seccomp/rootless callers
  (`grep -rn "seccomp=True|run_rootless_sandboxed|build_rootless_command" aegis/ scripts/`
  → only `aegis/sandbox.py` and its tests).

## 1. Round-2 finding verification

| ID | Status | Evidence |
|---|---|---|
| PR2-01 (Medium) | **Resolved** | `README.md:295-302` now uses `--public-key release.pub.json`, `cerebrus-aegis-v1.0.0.tar.gz` (matches `scripts/build_release.py` `cerebrus-aegis-{version}` naming and `docs/RELEASE.md:49`), and runs `npm --prefix console ci && npm --prefix console run build` before the E2E install/test commands. No angle-bracket or pipe placeholders remain in README shell code blocks. |
| PR2-02 (Medium) | **Resolved** | `README.md:13,242`, `docs/THREAT_MODEL.md:55,100-101,125`, `docs/PRODUCT_CHARTER.md:66-70,116`, and `docs/UPSTREAM_MAPPING.md:72,93-97` now say seccomp-bpf and rootless podman/gVisor are **library-only opt-in** and that no shipped CLI/worker/tool caller enables them yet. Grep confirms no caller passes `seccomp=True` or calls the rootless helpers outside `aegis/sandbox.py`. |
| PR2-03 (Low) | **Resolved** | `docs/RELEASE.md:250-254` backup list names `api_tokens`, `job_side_effects`, `outbox_deliveries`, and the other schema tables; matches `migrations/0001_init.sql` and `migrations/0002_job_fence.sql`. |
| PR2-04 (Low) | **Resolved** | `deploy/README.md:7-9` no longer states a stale numeric test count; it names the two test modules and separates verified-here from not-run-here. |
| PR2-05 (Low) | **Resolved** | `docs/RELEASE.md:198-210` has a secret → environment table with `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AEGIS_LIVE_GITHUB_TOKEN` → `AEGIS_GITHUB_TOKEN`, and `AEGIS_LIVE_NEO4J_URI` → `AEGIS_NEO4J_URI`; matches `.github/workflows/live-adapters.yml:17-21`. |
| PR2-06 (Low) | **Resolved** | `VERSION_RE = ^v\d+\.\d+\.\d+(?:-rc\.\d+)?$` in `scripts/build_release.py:56`, `scripts/render_release_notes.py:22`, and the shell check in `.github/workflows/release.yml:50`; `docs/RELEASE.md:28-33` states the same grammar and rejected forms; tests cover accepted/rejected forms. |
| PR2-07 (Low) | **Partially resolved (open note L-1)** | `docs/RELEASE.md:16-24` carries the explicit V2-06 cap. `docs/ROADMAP_V2.md:360-365` and `docs/EXPERTS_V2.md:82` still say "Round 1 fixes applied; re-review pending", cite the round-1 record, and state 870 tests, and neither tracker contains the cap/residual-risk entry. They do not claim V2-06 is done, so this is an honesty-safe but incomplete tracker update that the orchestrator must finish when closing the wave. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation / honesty | 9/10 | README, threat model, charter and upstream matrix now match the code, including library-only seccomp/rootless and optional signed-RoE scope entries; 884 tests / 12 skipped verified. |
| Release engineering and artifacts | 9/10 | Trusted-key verification, unsigned fail-closed, tracked-only tarballs, pinned version grammar, SBOM graph, checksums and release-notes template are consistent with code and tests. |
| CI and deployment docs | 8/10 | Compose console build, migration shipping, postgres fence tests, native crypto and E2E jobs are wired and statically checked; all remain unverified until CI runs. |
| Console E2E and API contract | 8/10 | Specs, fake control plane and required scenarios/viewports are present and referenced consistently in README/RELEASE/CI; no browser run here. |
| Onboarding and docs consistency | 8/10 | README Tests block runs as written after creating `release.pub.json`; remaining stale lines are minor and noted below. |
| Provenance and SBOM accuracy | 9/10 | Scoped purls, dependency graph, container source, checksum coverage and version policy are aligned; release-notes template placeholder wording is the only small gap. |
| Trackers | 6/10 | Honest ("in review") but still carry pre-round-2 status and omit the V2-06 cap entry required by P-06/PR2-07. |

## 3. Findings

No Blocker, High or Medium findings remain.

### L-1 (Low) — Wave trackers are not yet updated for round 2/3 or the V2-06 cap

- Files: `docs/ROADMAP_V2.md:360-365`, `docs/EXPERTS_V2.md:82`;
  cap text in `docs/RELEASE.md:16-24`.
- Evidence: `docs/ROADMAP_V2.md` says Wave 2 is "Round 1 fixes applied ... re-review
  pending" with "870 Python tests" and no V2-06 cap/residual-risk entry;
  `docs/EXPERTS_V2.md:82` says "In review: round 1 fixes applied, re-review pending"
  with `Last review record` = round-1. Round-2 fixes record claims PR2-07 updated the
  trackers with the cap, but that update is not in the tree yet.
- Why it matters: trackers are where readers check wave status; the cap and latest
  record must be there when the wave closes (P-06 / PR2-07 acceptance check).
- Required fix: on wave close, update both trackers to the latest review record,
  replace the test count with 884 (12 skipped), and add the explicit V2-06 cap
  (locally verified vs CI-only/unverified vs real-host drills) without marking V2-06
  fully done. Already planned by the orchestrator; no code change needed.
- Acceptance check: both trackers cite the round-3 records, contain the V2-06 cap
  and link `docs/RELEASE.md`; `grep "870 Python tests" docs/ROADMAP_V2.md` is empty.

### L-2 (Low) — Release-notes template still uses angle-bracket placeholders in the verify command

- File: `docs/releases/TEMPLATE.md:13`.
- Evidence: `- Verify: python3 scripts/build_release.py --verify <release-dir> --public-key <published-public-key>`.
  PR2-01 asked to avoid angle-bracket placeholders in shell code blocks in README and
  the release-notes template; README was fixed, the template line was not.
- Why it matters: the rendered draft release notes contain a verify command that is
  not copy-paste safe (if a reader copies it into a shell, `<...>` is redirection).
- Required fix: render or replace with concrete forms, for example
  `{{VERIFY_COMMAND}}` filled by `scripts/render_release_notes.py`, or
  `dist/release` and `release-pubkey.json` with prose saying to substitute the
  downloaded directory and out-of-band public key.
- Acceptance check: `grep -n "<" docs/releases/TEMPLATE.md` shows no shell-code
  angle-bracket placeholder; `tests.test_release_artifacts` still passes.

### L-3 (Low) — `deploy/README.md` "Honest limitations" contradicts V2-04/V2-06 additions

- File: `deploy/README.md` (`Honest limitations`, final bullet).
- Evidence: it says "Backups, restore drills, key rotation, and retention jobs are
  not included." V2-04 adds `EvidenceStore.rekey`/CLI `evidence rekey` and V2-06 adds
  the backup/restore procedure in `docs/RELEASE.md` (drills unexecuted).
- Why it matters: a deploy reader may miss the documented backup/restore procedure
  and rotation command; the statement is stale and understates available controls.
- Required fix: reword to "automated backup jobs, recorded restore drills, scheduled
  key-rotation jobs and retention/deletion jobs are not included; see `docs/RELEASE.md`
  for manual backup/restore and rotation commands (unverified here)."
- Acceptance check: wording matches `docs/RELEASE.md` §5 and `aegis evidence rekey`.

### L-4 (Low, note) — README release verify example assumes `release.pub.json` exists

- File: `README.md:296-298`.
- Evidence: the block runs `--verify /tmp/aegis-release --public-key release.pub.json`,
  but the block does not say to save the out-of-band public key to that filename;
  only the preceding comment points to `docs/RELEASE.md`.
- Why it matters: minor onboarding friction; the command fails cleanly if the file is
  missing, and `docs/RELEASE.md` explains the trust model.
- Required fix (optional): one short comment line above the verify command:
  "save the out-of-band public key JSON/hex as release.pub.json first".
- Acceptance check: README block is self-explanatory without opening RELEASE.md.

## 4. What was NOT verified

- **Docker image builds, Compose smoke, kind/Kubernetes deployment**: no Docker,
  kind or cluster here; only static workflow/script/deploy tests ran.
- **Playwright browser E2E**: no browser or `tests/e2e/node_modules` here; specs,
  config, fake server and console references checked by reading and static tests only.
- **GitHub Actions runs**: workflows read and statically validated; none ran here.
  Release signing secret handling and attestation were not executed.
- **Live adapters** (OpenAI, Anthropic, GitHub, Neo4j): no credentials; not run.
- **PostgreSQL live execution** of `migrations/0002_job_fence.sql` and fencing/
  side-effect/receipt SQL: skipped locally (no server/`psycopg`).
- **Native `cryptography` backend**: package absent; 2 parity tests skipped here
  (CI installs pinned `cryptography==44.0.0`).
- **Console `npm ci` / typecheck / unit tests / build**: `console/node_modules`
  absent; not run here.
- **Upgrade/rollback/backup/restore drills**: documented, not executed against a
  running stack.
- Release build from a clean committed tree with the CI signing secret: local tests
  build in temp git repos with generated keys, not with the repository secret.

## 5. Verdict

**NO FURTHER REQUIRED CHANGES**

All Blocker, High and Medium findings from rounds 1 and 2 in the product/provenance
lens are resolved. Optional low notes L-1..L-4 remain; L-1 (tracker update with the
V2-06 cap and round-3 record) should be done by the orchestrator when closing the
wave. Wave 2 / V2-06 are not fully done while CI-only and real-host checks stay
unverified.
