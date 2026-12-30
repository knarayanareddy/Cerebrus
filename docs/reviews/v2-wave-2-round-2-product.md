# Wave 2 — Round 2 — Product & Provenance Critic

Date: 2026-12-30. Reviewer: fresh Product & Provenance Critic (did not implement or
fix Wave 2). Scope: uncommitted Wave 2 work (V2-03 fencing/idempotency, V2-04
crypto/sandbox/port scope, V2-06 delivery/release) checked against
`docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md` §3/§6, `docs/review-process.md`, and
the round-1 Product record `docs/reviews/v2-wave-2-round-1-product.md` plus
`docs/reviews/v2-wave-2-round-1-fixes.md`.

## Commands run

- `python3 -m unittest discover -s tests -t .` → `Ran 870 tests in 255.285s`,
  `OK (skipped=12)`, exit 0.
- `python3 -m unittest tests.test_release_artifacts` → `Ran 33 tests`, `OK`.
- `python3 -m unittest tests.test_deploy_manifests` → `Ran 24 tests`,
  `OK (skipped=1)`.
- `python3 -m unittest tests.test_release_artifacts tests.test_deploy_manifests tests.test_pin_drift`
  → exit 0.
- Doc/config greps for stale claims, test counts, secret names, version grammar,
  and seccomp/rootless callers; read of README, RELEASE.md, deploy/README.md,
  workflows, release scripts, template, trackers, E2E package/specs, fake server,
  Dockerfile, ConfigMap, and Go migration loader.

## 1. Round-1 finding verification

| ID | Status | Evidence |
|---|---|---|
| P-01 | **Resolved**, residual wording gap PR2-02 | README now states port/method scope is optional signed-RoE entries, fence tokens/idempotency, opt-in seccomp/rootless, `AEGIS2` default and legacy `AEGIS1`, CLI rotation, migrations 0002, and 870 tests / 12 skipped (matches my full-suite run). No stale "no port scope" / "no fencing token" / "no seccomp" claims remain. |
| P-02 | **Resolved** | `.github/workflows/ci.yml` `compose-smoke` job sets up Node and runs `npm ci && npm run build` in `console/` before `scripts/compose_smoke.py`; `controlplane.Dockerfile:24` copies `console/dist`. |
| P-03 | **Resolved** | `deploy/docker/controlplane.Dockerfile:24` copies `migrations/`; `controlplane/cmd/aegis-controlplane/main.go:45-70,99-111` lists and applies sorted `*.sql`; `deploy/k8s/01-configmap.yaml` sets `AEGIS_MIGRATIONS_PATH: /app/migrations`; deploy tests assert 0002 is shipped. |
| P-04 | **Resolved** | `scripts/build_release.py:104-118` packages `git ls-files --cached` only; `:342-350` marks untracked non-ignored files dirty and refuses without `--allow-dirty`; manifest records `untracked_files`; tests pass. |
| P-05 | **Resolved** | `cmd_verify` (`scripts/build_release.py:481-571`) fails closed without `--public-key`/`--key`; `--allow-bundled-key` labels `trusted_key: false` with a warning; docs/RELEASE §"Verification and trust model" states the out-of-band key rule; replacement-set test passes. |
| P-06 | **Partially resolved** (PR2-07 Low) | Explicit V2-06 cap is in `docs/RELEASE.md:16-24`; `docs/ROADMAP_V2.md:362-365` and `docs/EXPERTS_V2.md:84` still say "in review" and do not contain the cap/residual-risk entry itself. No "fully done" claim exists. |
| P-07 | **Resolved** | `release.yml` renders notes with `scripts/render_release_notes.py` and `docs/releases/TEMPLATE.md`; static test asserts `--notes-file` is not `docs/RELEASE.md`. |
| P-08 | **Resolved** (CI-only) | `ci.yml` python job installs pinned `cryptography==44.0.0` and runs `tests.test_crypto_native tests.test_crypto tests.test_ed25519 tests.test_evidence_encryption`. Not executable in this VM (package absent). |
| P-09 | **Resolved** | `_npm_components` percent-encodes purls (`scripts/build_release.py:189-190`); SBOM root `dependsOn` lists Go/npm/container refs (`:300-314`); container `aegis:source` records the parsed file (`:232,248`); `SHA256SUMS` covers `manifest.sig` and `release-key.json` (`:453-456`); tests pass. |
| P-10 | **Partially resolved** (PR2-01 Medium) | README now lists native crypto, release, clean-install and E2E commands and RELEASE uses a trusted public key, but the README release/E2E command block is not runnable as written. |
| P-11 | **Resolved** (count defect PR2-04 Low) | `deploy/README.md` separates verified here vs not run here and references `docs/RELEASE.md`; the test count in the paragraph is stale. |
| P-12 | **Resolved** (naming doc gap PR2-05 Low) | `live-adapters.yml:17-22` reads `secrets.AEGIS_LIVE_NEO4J_URI`; `scripts/live_adapter_smoke.py` rejects userinfo; tests pass. |

## 2. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation / honesty | 7/10 | Stale claims and test count are fixed and verified; seccomp/rootless are presented as "opt-in" but have no operator-facing switch. |
| Release engineering and artifacts | 8/10 | Trusted-key verification, tracked-only tarballs, `SOURCE_DATE_EPOCH`, SBOM graph and release-notes template are sound; version grammar text and backup table list are off. |
| CI and deployment docs | 8/10 | Compose console build, migration shipping, Postgres fence tests and native-crypto job are wired; live-adapter secret names are under-documented. |
| Console E2E and API contract | 8/10 | Specs cover the required scenarios and viewports against the loopback fake; browser execution remains unverified here. |
| Onboarding and docs consistency | 6/10 | README release/E2E commands fail as written; `deploy/README.md` count and RELEASE backup table name are wrong. |
| Provenance and SBOM accuracy | 8/10 | Scoped purls, dependency graph, container source and checksum coverage fixed; version regex is looser than the documented policy. |
| Trackers | 7/10 | Wave status is honest ("in review, re-review pending"); the V2-06 cap is not yet recorded in the two trackers. |

## 3. Findings

### PR2-01 (Medium) — README "Tests" release and E2E commands fail as written

- File: `README.md:295-301`; related `docs/releases/TEMPLATE.md:10`.
- Evidence:
  - `python3 scripts/build_release.py --verify /tmp/aegis-release --public-key <trusted-key.json|hex>`
    uses shell redirection metacharacters (`<`, `|`, `>`) inside a copy-paste
    command. Run as-is, bash redirects from a file named `trusted-key.json` and
    pipes into `hex`, so the command fails before Python runs.
  - `python3 scripts/check_clean_install.py --artifact /tmp/aegis-release/cerebrus-1.0.0.tar.gz`
    names a file that does not exist. `scripts/build_release.py:374` builds
    `prefix = f"cerebrus-aegis-{version}"`, so `--version v1.0.0` creates
    `cerebrus-aegis-v1.0.0.tar.gz` (matching `docs/RELEASE.md:42` and
    `docs/releases/TEMPLATE.md:10`). `find_tarball` (`scripts/check_clean_install.py:56-60`)
    treats the missing path as a directory, finds 0 tarballs and exits with
    "expected one cerebrus-aegis-*.tar.gz".
  - The E2E command at `README.md:301` installs Playwright and runs
    `npm --prefix tests/e2e test` without first building `console/dist`.
    `tests/e2e/playwright.config.ts` starts `fake_controlplane.py --dist console/dist`
    and `fail_controlplane.py:734-735` warns and serves no console when the dist
    is absent, so every browser test fails on a fresh checkout. `docs/RELEASE.md:171-176`
    includes the console build; the README block does not.
- Why it matters: P-10 was about onboarding discoverability. The new block
  lists the commands but a new developer following it hits immediate failures,
  which weakens the "clean install reproduces the result" story.
- Required fix: use a safe placeholder file name (for example
  `--public-key release-pubkey.json` after "save the out-of-band public key
  first") and the real path (`--artifact /tmp/aegis-release`, or the
  `cerebrus-aegis-v1.0.0.tar.gz` filename). Add the
  `npm --prefix console ci && npm --prefix console run build` step before the
  E2E command. Avoid angle-bracket/pipe placeholders inside shell code blocks
  in the README and the release-notes template.
- Acceptance check: on a clean checkout, copy-pasting the release build, verify,
  clean-install and E2E commands (after creating the named public-key file and
  building the console) succeeds; the verify example matches the file naming in
  `docs/RELEASE.md` and the release notes template.

### PR2-02 (Medium) — Seccomp profile and rootless/gVisor runner are called "opt-in", but no CLI, worker or scan path can enable them

- File: `README.md:13`, `README.md:242`, `docs/THREAT_MODEL.md:55`, `:100-101`,
  `:125`; code: `aegis/sandbox.py:15-31,725-733`; callers:
  `aegis/tools_active.py:368`, `aegis/sessions.py:19,30`, `aegis/remediation.py:476`.
- Evidence:
  - `run_sandboxed(..., seccomp=False)` defaults off; grep across `aegis/`
    shows no caller passes `seccomp=True`, and no code outside
    `aegis/sandbox.py` calls `run_rootless_sandboxed`/`build_rootless_command`.
  - `python3 -m aegis sandbox --help` is not a command (CLI choices list has no
    `sandbox`), and `aegis/cli.py` has no `seccomp`, `runsc` or `podman` option.
  - Only tests exercise the profile and builders. The README section (b)
    "Optional adapters — present, not on the default scan path" lists "opt-in
    seccomp-bpf profile and rootless podman/gVisor sandbox runner (both fail
    closed when requested but unavailable; not the default)"; the security
    notes give the library keyword but not the reachability limit; the threat
    model says "opt-in" without saying it is library-only.
- Why it matters: `docs/EXPERTS_V2.md` §6 and AGENTS.md rule 11 require
  accurate claims about what works. As written, an operator can believe the
  default scan/tool sandbox can be hardened with an option, when it currently
  requires changing Python code. This is also relevant to V2-04's acceptance
  check on seccomp/container scope.
- Required fix: state explicitly in `README.md` (sections (b) and OS sandbox
  note) and `docs/THREAT_MODEL.md` (row 7, trust assumptions, residual table)
  that both are **library-API opt-ins only and are not wired into the CLI,
  runner or worker in this wave**; the default R2/R3 sandbox remains the
  namespace + rlimit backend unless code calls `run_sandboxed(seccomp=True)` or
  the rootless helpers directly. Do not imply an operator switch exists unless
  one is added.
- Acceptance check: README and threat model contain the "library-only / not
  wired into CLI/runner/worker" statement; grep of docs for "opt-in seccomp"
  cannot be read as an end-user flag.

### PR2-03 (Low) — Backup checklist names a table that does not exist (`tokens` instead of `api_tokens`) and omits new V2-03 tables

- File: `docs/RELEASE.md:231-233`; schema: `migrations/0001_init.sql:96`,
  `migrations/0002_job_fence.sql`.
- Evidence: the backup verification list reads `outbox`, `jobs`, `users`,
  `sessions`, `tokens`, `memories`. The schema defines `api_tokens`, not
  `tokens`. It also does not list the new `job_side_effects` and
  `outbox_deliveries` tables from migration 0002.
- Why it matters: an operator following the drill will look for a missing
  table and may think the backup is incomplete, or may not verify the new
  fencing/idempotency state.
- Required fix: replace `tokens` with `api_tokens` and add the 0002 tables
  (`job_side_effects`, `outbox_deliveries`) to the list.
- Acceptance check: the table list matches `migrations/0001_init.sql` and
  `migrations/0002_job_fence.sql`.

### PR2-04 (Low) — `deploy/README.md` reports stale test counts for the release/deploy test files

- File: `deploy/README.md:7-9`.
- Evidence: it attributes "50 tests with 1 skipped console-build check" to
  `tests/test_release_artifacts.py`. Actual counts in this review:
  `tests.test_release_artifacts` → 33 tests, 0 skipped;
  `tests.test_deploy_manifests` → 24 tests, 1 skipped; combined 57 tests with
  1 skipped. The "50" figure is the pre-round-1 combined count.
- Why it matters: the paragraph is the deploy artifacts' verification record;
  wrong numbers undermine the provenance claim.
- Required fix: write the measured counts: 24 tests in
  `tests/test_deploy_manifests.py` (1 skipped console-build check) and 33 in
  `tests/test_release_artifacts.py` (57 combined, 1 skipped).
- Acceptance check: the numbers match re-running both modules.

### PR2-05 (Low) — Live-adapter secret names are under-documented: workflow expects `AEGIS_LIVE_GITHUB_TOKEN`, docs imply `AEGIS_GITHUB_TOKEN` is the secret name

- File: `docs/RELEASE.md:184-187`, `.github/workflows/live-adapters.yml:17-22`,
  `scripts/live_adapter_smoke.py:10-14`.
- Evidence: the docs list environment variable names
  (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AEGIS_GITHUB_TOKEN`,
  `AEGIS_NEO4J_URI`) and say "All four values come from repository secrets
  (`AEGIS_LIVE_NEO4J_URI` for Neo4j)". The workflow maps
  `AEGIS_GITHUB_TOKEN: ${{ secrets.AEGIS_LIVE_GITHUB_TOKEN }}` and
  `AEGIS_NEO4J_URI: ${{ secrets.AEGIS_LIVE_NEO4J_URI }}`. Only the Neo4j
  secret-name remap is documented.
- Why it matters: an operator who creates a repository secret named
  `AEGIS_GITHUB_TOKEN` sees the scheduled workflow skip the GitHub adapter
  silently.
- Required fix: document the exact repository secret names
  (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AEGIS_LIVE_GITHUB_TOKEN`,
  `AEGIS_LIVE_NEO4J_URI`) next to the environment variable names (or rename the
  workflow mapping to match the env names).
- Acceptance check: the RELEASE.md live-adapter section lists every repository
  secret name used in `live-adapters.yml`.

### PR2-06 (Low) — Release version grammar in docs is narrower than the validators

- File: `docs/RELEASE.md:28-29`; `scripts/build_release.py:46`;
  `.github/workflows/release.yml:42-51`;
  `scripts/render_release_notes.py:19`.
- Evidence: docs say versions are `vMAJOR.MINOR.PATCH` (pre-release `-rc.N`)
  and "`scripts/build_release.py` rejects any other format". The regex in all
  three places is `^v?[0-9][0-9A-Za-z_.+-]{0,63}$`, which accepts `2.0.0`
  without `v`, `v2.1`, `v2.0.0junk` and similar strings; the release workflow
  triggers on tags `v*` but accepts a dispatch input without `v`.
- Why it matters: release identity and provenance assume one version grammar;
  loose validation can produce inconsistent tags/artifact names.
- Required fix: either tighten the regex (for example
  `^v\d+\.\d+\.\d+(?:-rc\.\d+)?$`) in `build_release.py`,
  `render_release_notes.py` and the workflow, or document the actual accepted
  grammar and require the `v` prefix consistently.
- Acceptance check: tests for both accepted `v1.2.3`/`v1.2.3-rc.1` and rejected
  `2.0.0`, `v1.2`, `v1.2.3junk`; docs and workflow agree.

### PR2-07 (Low) — Trackers still lack the explicit V2-06 cap entry required by round-1 P-06

- File: `docs/ROADMAP_V2.md:362-365`, `docs/EXPERTS_V2.md:84`; cap in
  `docs/RELEASE.md:16-24`.
- Evidence: both trackers say Wave 2 is "in review ... re-review pending" with
  an unverified list, but neither contains the explicit V2-06 cap/residual-risk
  entry that P-06 asked to place in `docs/ROADMAP_V2.md` and
  `docs/EXPERTS_V2.md`. Only `docs/RELEASE.md` carries the cap text.
- Why it matters: the cap currently lives in one file; the trackers are where
  readers check wave status, and the round-1 acceptance check named them.
- Required fix: when this wave closes, update both trackers with the V2-06 cap
  (CI-only checks: image builds, Compose/kind, Playwright E2E, Postgres fence
  tests, native crypto; real-host drills: upgrade/rollback/backup/restore) and
  the round-2 review record, without calling V2-06 fully done while they are
  unverified.
- Acceptance check: both trackers contain the cap/residual-risk entry and point
  to `docs/RELEASE.md` and the latest review record.

## 4. What was NOT verified

- **Docker image builds, Compose smoke, kind/Kubernetes deployment**: no Docker
  daemon, kind or cluster here. Workflows and scripts were checked statically;
  CI jobs remain unverified until a workflow run completes.
- **Playwright browser E2E**: no browser and no `tests/e2e/node_modules` here.
  Specs, config, fake-control-plane routes and console references were checked
  by reading and grep; no browser execution.
- **GitHub Actions runs**: workflows were read and static tests pass; none ran
  here. Release signing secret handling in Actions was not executed.
- **Live adapters** (OpenAI, Anthropic, GitHub, Neo4j): no credentials; not
  run.
- **PostgreSQL live execution** of `migrations/0002_job_fence.sql` and the
  fencing/side-effect/receipt SQL: skipped locally (no server/`psycopg`).
- **Native `cryptography` backend**: package absent; 2 parity tests skipped
  here (CI installs it).
- **Console `npm ci`, typecheck, unit tests and build**: `console/node_modules`
  absent; not run here.
- **Release build from a clean committed tree with the CI signing secret**:
  release scripts were exercised through tests (temp git repos, generated
  keys), not with the repository secret.
- Full Python suite was re-run for this review: `Ran 870 tests`, `OK
  (skipped=12)`.

## 5. Verdict

**CHANGES REQUIRED** — fix PR2-01 and PR2-02 (Medium) and address PR2-03..PR2-07
(Low, including the tracker cap update when the wave closes) before closing
Wave 2.
