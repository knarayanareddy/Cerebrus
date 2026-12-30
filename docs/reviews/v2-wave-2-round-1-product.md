# Wave 2 — Round 1 — Product & Provenance Critic

Date: 2026-12-30. Scope: uncommitted Wave 2 work (V2-03 fencing/idempotency, V2-04
crypto/sandbox/port scope, V2-06 delivery/release) reviewed against
`docs/ROADMAP_V2.md`, `docs/EXPERTS_V2.md` §3/§6 and `docs/review-process.md`.
This critic did not implement the wave.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation / honesty | 4/10 | README and `docs/THREAT_MODEL.md` still deny port scope, fencing tokens, seccomp and key rotation that V2-03/V2-04 added; test count is stale (750 vs 849). |
| Release engineering and artifacts | 6/10 | Builder, signing and SBOM run locally, but self-delivery `release-key.json` is treated as a trust anchor, untracked files can ship under `dirty:false`, and the draft release body is the process doc. |
| CI and deployment docs | 5/10 | `compose-smoke` CI job cannot build the control-plane image (no `console/dist` in a fresh checkout); control-plane image/configmap apply only `0001_init.sql`. |
| Console E2E and API contract | 8/10 | Specs match console labels, routes, roles and SSE `Last-Event-ID` behavior; fake server is smoke-tested. No browser run here. |
| Onboarding and docs consistency | 5/10 | Release doc commands are usable, but README test/verification sections and the Wave 2 tracker are out of date and omit E2E/release commands. |
| Provenance and SBOM accuracy | 6/10 | CycloneDX SBOM lists files/modules; scoped npm purls are wrong, dependency graph is empty, container source label is hard-coded. |

## 2. Findings

### P-01 — High — README and threat model contradict Wave 2 code

- File: `README.md:3,9,13,21,25,33,146,236,241,243,245`;
  `docs/THREAT_MODEL.md:64,123`.
- Evidence:
  - `README.md:9` and `README.md:245` say "**no port scope**", but V2-04 adds
    port/protocol/method scope patterns in `aegis/scope.py`, `aegis/policy.py`,
    `aegis/egress.py` and tests `tests/test_scope_ports.py`.
  - `README.md:241` says "Job leases/reclaim/retry exist but have no fencing
    token", and `docs/THREAT_MODEL.md:64` says "no fencing token"; V2-03 adds
    `fence_token`, `job_side_effects`, `outbox_deliveries`
    (`migrations/0002_job_fence.sql`, `aegis/pgstore.py`, `aegis/worker.py`).
  - `README.md:236` says the sandbox "has no seccomp"; V2-04 adds the opt-in
    seccomp profile and rootless/gVisor builders (`aegis/sandbox.py`).
  - `README.md:243` says "Key rotation and retention jobs are not implemented";
    V2-04 adds `rekey()` / `previous_cipher_keys` and retention defaults.
  - `README.md:13` lists "native constant-time crypto, seccomp/container
    isolation, job fencing, port scope, and signed releases" as roadmap not
    built; they are now opt-in/partial implementations.
  - `README.md:25` reports "750 Python tests OK (9 skipped)" dated 2026-12-29;
    the current suite reports `Ran 849 tests ... OK (skipped=11)` (run in this
    review).
  - `README.md:146` says the control plane applies `migrations/0001_init.sql`
    only, while V2-03 adds `0002_job_fence.sql`.
- Why it matters: the top-level product claim and threat model are the first
  provenance artifacts a reader trusts. They now understate implemented
  controls and give a wrong test baseline, and `docs/EXPERTS_V2.md` §6 forbids
  any claim that does not match the code. It also hides residual limits the
  new code still has (seccomp/rootless are opt-in; native crypto is absent
  here).
- Required fix: update the README "what this is", roadmap, verification table,
  security notes, test count and `docs/THREAT_MODEL.md` row 16 and residual
  table to state exactly what V2-03/V2-04 added, what stays opt-in, and what
  is unverified here (native crypto, rootless/gVisor, live PG, live GitHub).
  Say port/method scope exists only when present in the signed RoE.
- Acceptance check: `grep -nE "no port scope|no fencing token|no seccomp|
  not implemented" README.md docs/THREAT_MODEL.md` returns no statement that
  contradicts V2-03/V2-04; README test line matches a fresh
  `python3 -m unittest discover -s tests -t .` run; README lists
  `845+` test count with the current skip count.

### P-02 — High — `compose-smoke` CI job cannot build the control-plane image

- File: `.github/workflows/ci.yml` (`compose-smoke` job);
  `deploy/docker/controlplane.Dockerfile:24`;
  `deploy/docker-compose.yml:30-33`; `scripts/compose_smoke.py:120`.
- Evidence: the `compose-smoke` job runs only checkout, setup-python and
  `python3 scripts/compose_smoke.py --timeout 300`. The compose control-plane
  service builds `deploy/docker/controlplane.Dockerfile` from context `..`, and
  that Dockerfile has `COPY console/dist /app/console/dist`. `console/dist` is
  gitignored and absent on a fresh checkout; the job has no `setup-node` /
  `npm ci && npm run build` step (unlike the `images`, `kind` and `release`
  jobs). `scripts/compose_smoke.py` runs `docker compose up -d --build`, which
  fails on that `COPY`.
- Why it matters: the roadmap acceptance for V2-06 is "CI builds every image
  and runs Compose smoke". As written, the Compose job fails before testing
  the stack.
- Required fix: add a Node setup + console build step to the `compose-smoke`
  job before running `scripts/compose_smoke.py` (or make the control-plane
  Dockerfile build the console itself with a Node stage), keeping the failure
  mode explicit. Do not add a skip.
- Acceptance check: a CI run of `compose-smoke` builds all images and reaches
  the `/healthz` + login assertions; the job log shows `console/dist` created
  before `docker compose up --build`.

### P-03 — Medium — Control-plane image and Kubernetes configmap apply only migration `0001`

- File: `deploy/docker/controlplane.Dockerfile:23,29`;
  `deploy/k8s/01-configmap.yaml:10`;
  `controlplane/cmd/aegis-controlplane/main.go:31,65-68`;
  `docs/RELEASE.md:160-166`.
- Evidence: `controlplane.Dockerfile` copies only
  `migrations/0001_init.sql` and sets `AEGIS_MIGRATIONS_PATH` to that file;
  `01-configmap.yaml` sets the same path. The Go entrypoint applies one
  migrations file. V2-03 adds `migrations/0002_job_fence.sql`
  (`fence_token`, `job_side_effects`, `outbox_deliveries`). The Python
  `PostgresStore` applies 0001+0002 only when a Python process connects.
  `docs/RELEASE.md` says "Migrations are idempotent SQL files under
  `migrations/` (`0001_init.sql`, and `0002_job_fence.sql` from V2-03 when
  present). Apply them before starting the new control plane/worker."
- Why it matters: in Compose and kind, a control plane started before any
  worker never creates the fencing and side-effect tables. Go tolerates the
  missing column for reads/retry (`postgres.go:369,394`), so this fails
  quietly: retries cannot bump `fence_token`, and the release upgrade
  procedure in `docs/RELEASE.md` cannot be followed with the shipped image.
- Required fix: copy the whole `migrations/` directory in
  `controlplane.Dockerfile`, make `main.go` apply `0001` then `0002` in order
  (or a migration list), and update `deploy/k8s/01-configmap.yaml` to point at
  a directory or include both. Keep the single-file env override working for
  compatibility. Update `deploy/README.md` if paths change.
- Acceptance check: static/deploy test asserts `0002_job_fence.sql` is present
  in the control-plane image/configmap; a Compose/kind smoke or migration test
  shows `schema_migrations` has `0001` and `0002` after control-plane start
  alone.

### P-04 — Medium — Untracked files can ship under `"dirty": false`

- File: `scripts/build_release.py:131-141,307,352-360`;
  `docs/RELEASE.md:30-37`.
- Evidence: `collect_files` uses `git ls-files --cached --others
  --exclude-standard` (tracked plus untracked non-ignored files), while the
  dirty check is `git status --porcelain --untracked-files=no`. A checkout
  with untracked source files therefore packages them, succeeds without
  `--allow-dirty`, and records `"dirty": false` and the HEAD commit in the
  manifest. `docs/RELEASE.md` says the manifest records "the exact commit,
  file count and artifact hashes" and the SBOM lists every packaged file.
- Why it matters: the commit in the manifest does not reproduce the artifact.
  Provenance claims depend on commit + hashes; a reviewer cannot rebuild the
  release from the recorded commit.
- Required fix: either fail/flag dirty when untracked non-ignored files exist
  (for example include `--untracked-files=normal` and record `untracked`), or
  package only tracked files in release builds. Add a test where an untracked
  file either refuses the build or marks `dirty: true` and the manifest records
  it.
- Acceptance check: `tests.test_release_artifacts` has a test proving a clean
  checkout without the untracked file cannot be silently packaged as
  `dirty: false`; `docs/RELEASE.md` matches the chosen behavior.

### P-05 — Medium — `release-key.json` is a self-delivery trust anchor and verification guidance is misleading

- File: `scripts/build_release.py:368,419-449`;
  `docs/RELEASE.md:37,46-72`.
- Evidence: `cmd_verify` verifies `manifest.sig` with `release-key.json` when
  `--key` is omitted. That key sits in the same release directory, so an
  attacker who edits `manifest.json`, re-signs it with a new key and replaces
  `release-key.json` passes `--verify`; the docs list `--key release.key`
  (the signer's private key, which external verifiers do not have) and never
  say that `release-key.json` is not an authenticity anchor. The GitHub
  provenance attestation covers only the tarball, not `manifest.sig`,
  `sbom.cdx.json` or `release-key.json`.
- Why it matters: `docs/RELEASE.md:66-72` says old public keys must be kept
  and manifests stay valid with their recorded key id, but the tool has no
  way to pin an expected key id/fingerprint. A user can read "signature valid"
  as proof of origin when it only proves internal consistency.
- Required fix: require or accept a trusted public key/key id/fingerprint for
  release verification; when only bundled `release-key.json` is present,
  print an explicit "self-consistent, not verified against a trusted key"
  result or fail under a strict flag. Document the trust model in
  `docs/RELEASE.md` and how to distribute the release public key out-of-band.
  Consider attesting the manifest/SBOM as well.
- Acceptance check: a test tampers with manifest + re-signs + replaces
  `release-key.json` and verifies that trusted-key mode fails; docs state the
  trust boundary; verify output labels the bundled-key case.

### P-06 — Medium — V2-06 acceptance checks are open and trackers still say "not started"

- File: `docs/ROADMAP_V2.md` (V2-06 acceptance and §6 wave status);
  `docs/EXPERTS_V2.md` §5; `docs/RELEASE.md:5-13,174-201`.
- Evidence: V2-06 acceptance requires "Upgrade, rollback, backup, and restore
  drills pass and are recorded", and CI to build every image and run Compose
  and kind. `docs/RELEASE.md:174-201` states the drills were not executed and
  no drill result is recorded; Docker/Kind/Playwright and GitHub Actions were
  not run here. The trackers still list Wave 2 as "Not started". Per
  `docs/EXPERTS_V2.md` §4, a wave can close only with `NO FURTHER REQUIRED
  CHANGES` or an explicit recorded cap with residual risks.
- Why it matters: without an explicit cap, a later reader could treat V2-06 as
  complete when CI/drills never ran. Honesty is good in `docs/RELEASE.md` but
  the roadmap and expert tracker do not yet carry that cap.
- Required fix: after the review loop closes, update the wave trackers to
  record exactly which V2-06 checks are verified locally, which are CI-only
  and unverified until a CI run, and which (drills) need a real host; record
  residual risks and do not mark V2-06 done until those pass. Keep the
  item-level status explicit.
- Acceptance check: `docs/ROADMAP_V2.md` and `docs/EXPERTS_V2.md` contain the
  cap/residual-risk entry for V2-06; no sentence calls Wave 2 or V2-06 fully
  done while the drills/CI checks are unverified.

### P-07 — Medium — Draft release body uses the release-engineering doc as release notes

- File: `.github/workflows/release.yml:92-99`;
  `docs/RELEASE.md:5-13`.
- Evidence: `gh release create ... --notes-file docs/RELEASE.md` publishes
  the full release procedure as the draft release notes. The doc opens with
  "Status in the development VM ... Not run here: Docker image builds ...
  GitHub Actions ... remain unverified until CI runs them", which is wrong as
  release notes once CI runs and includes internal procedure text.
- Why it matters: operator-facing release notes would be inaccurate and
  don't describe the release contents or verification evidence. Roadmap
  V2-06/RELEASE checklist step 5 asks to record CI links and unverified items
  in the release notes.
- Required fix: add a dedicated release-notes source (for example
  `docs/releases/vX.Y.Z.md` or generate notes from commits plus a template),
  and keep `docs/RELEASE.md` as the process guide. Include verification
  evidence and the unverified list from CI in the draft body.
- Acceptance check: workflow references the release-notes file/template;
  static test asserts `--notes-file` is not `docs/RELEASE.md`; the checklist
  in `docs/RELEASE.md` matches.

### P-08 — Medium — Native crypto tests always skip in CI

- File: `.github/workflows/ci.yml` (`python` job);
  `tests/test_crypto_native.py`; `docs/THREAT_MODEL.md:81-84`.
- Evidence: the Python CI job installs no packages, so
  `tests.test_crypto_native` skips both parity classes (2 skipped reported in
  the Wave 2 local run; `docs/THREAT_MODEL.md` says "native parity tests skip
  here and were not run live"). V2-04 acceptance says "Native and pure-Python
  implementations pass the same RFC vectors".
- Why it matters: the optional native backend path and versioned-label
  interchange are never exercised by the project's CI; a regression in the
  lazy import/label handling would ship unnoticed.
- Required fix: in CI, install a pinned `cryptography` wheel (test-only; do not
  add it to the core) and run `tests.test_crypto_native` with native tests
  enabled, or add a separate job. Keep local skip behavior and label local
  non-verification.
- Acceptance check: CI log shows `tests.test_crypto_native` with 0 skips and
  parity tests passed; local skip remains clearly labeled.

### P-09 — Low — SBOM/PURL and checksum accuracy gaps

- File: `scripts/build_release.py:176-197,207-218,257-286,378-385`.
- Evidence: for scoped npm packages the purl is built as
  `pkg:npm/@scope/pkg@version`; purl requires percent-encoding (`%40scope`).
  The SBOM `dependencies` array lists only `{"ref": "cerebrus-aegis",
  "dependsOn": []}`, so the dependency graph claims no dependencies while Go,
  npm and container components are listed. `_container_components` tags all
  images with `aegis:source = deploy/docker` even when parsed from
  `deploy/docker-compose.yml` or `deploy/k8s/*.yaml`. `SHA256SUMS` covers
  tarball, SBOM and manifest but not `manifest.sig` or `release-key.json`.
- Why it matters: SBOM consumers and scanners rely on valid purls and a
  dependency graph; inaccurate metadata weakens the provenance claim.
- Required fix: quote scoped npm names (`%40`), declare dependencies from the
  root ref to each component, record the real source file for containers, and
  include `manifest.sig` / `release-key.json` in `SHA256SUMS` if they are
  published.
- Acceptance check: SBOM test covers a scoped package purl (`pkg:npm/%40...`)
  and non-empty `dependsOn` for Go/npm components; container source properties
  match the parsed file.

### P-10 — Low — Onboarding: README "Tests" and release verification commands are incomplete

- File: `README.md` "Tests" section (around line 257);
  `docs/RELEASE.md:44-58`.
- Evidence: the README Tests block has no command for
  `python3 scripts/build_release.py ...`, `scripts/check_clean_install.py`,
  `tests/e2e` (`npm ci && npx playwright install chromium && npm test`), or
  the new workflow checks. `docs/RELEASE.md` verification uses `--key
  release.key`, which a consumer verifying a downloaded release does not have
  (see P-05). `python3 scripts/check_clean_install.py --artifact ...` non-quick
  path does pass locally (verified in this review).
- Why it matters: a new developer cannot discover the release/E2E checks from
  the main README; verification instructions send readers to a key they cannot
  have.
- Required fix: add a short "Release and E2E checks" block to README Tests
  linking `docs/RELEASE.md`, and correct the verification example to use a
  trusted public key/fingerprint (or label the bundled-key check).
- Acceptance check: README lists the E2E and release commands; the
  `docs/RELEASE.md` verify example works for an external verifier with only
  public material.

### P-11 — Low — `deploy/README.md` verification paragraph mixes local and CI state

- File: `deploy/README.md:8-14`.
- Evidence: it says "the console build was run" and then "CI now runs three
  deployment checks that were not executed in this VM". It does not mention
  that the test suite now includes `tests/test_release_artifacts.py` (24 tests)
  and the Wave 2 release/E2E artifacts, and "the console build was run" is not
  true in the current VM state (`console/node_modules` absent). It is honest
  about Docker/Kind, so this is Low.
- Why it matters: onboarding document should say what a reader can run right
  now and what is historical v1.0 evidence.
- Required fix: rephrase to separate "verified here (Python/static release
  tests)" from "not run in this VM (Docker/Kind/Playwright)" and reference
  `docs/RELEASE.md`.
- Acceptance check: deploy/README status matches README verification table.

### P-12 — Low — Live adapter workflow puts a URI that can contain credentials in repository variables

- File: `.github/workflows/live-adapters.yml:17-22`;
  `scripts/live_adapter_smoke.py:111-140`.
- Evidence: `AEGIS_NEO4J_URI: ${{ vars.AEGIS_NEO4J_URI }}` reads a
  repository variable, not a secret. A Neo4j URI can carry
  `user:password@host`; repository variables are visible to collaborators and
  not masked in logs (the script does not print the URI, but the workflow
  value is not secret-protected). The script only parses host/port and never
  sends credentials, so impact is limited.
- Why it matters: encourages storing a credential-bearing URI in a non-secret
  location.
- Required fix: move the URI to `secrets.AEGIS_LIVE_NEO4J_URI` (or require a
  credential-free URI and document it), and validate no userinfo is present.
- Acceptance check: workflow uses `secrets.` for the URI or the script rejects
  userinfo; docs match.

## 3. What was NOT verified

- Docker image builds, Docker Compose smoke (`scripts/compose_smoke.py`), and
  kind/Kubernetes deployment (`scripts/kind_smoke.py`): no Docker daemon,
  kind, kubectl or cluster in this VM. Workflow/script correctness checked
  statically only; P-02 blocks Compose in CI as written.
- Playwright browser E2E (`tests/e2e/`): no browser and no `node_modules` in
  this VM. Specs were checked by reading against `console/src` labels, routes,
  roles, API paths and SSE handling; the fake control plane protocol was
  smoke-tested by `tests.test_release_artifacts` and passes (26 tests). The
  webServer startup, selectors and Last-Event-ID reconnect were not run in a
  browser.
- GitHub Actions execution: neither the workflows nor the release signing
  secret were run here. Workflow YAML was checked by static tests only.
- Live adapter checks (OpenAI, Anthropic, GitHub, Neo4j): no credentials, not
  run.
- PostgreSQL live migration `0002_job_fence.sql` and fencing behavior: no
  PostgreSQL server or `psycopg` here; `tests.test_pgstore`/`test_outbox`/
  `test_job_fence` PG parts skip.
- `cryptography` native backend: not installed; native parity tests skip
  (2 skipped). Rootless podman/gVisor runner: binaries absent, not run.
- Release builder signing with a real repository secret, attestation and
  `gh release create`: not run. Local unsigned and signed (via
  `test_release_artifacts` loopback key) build/verify paths ran; non-quick
  clean-install check ran `python3 scripts/check_clean_install.py --artifact`
  in this review and returned `ok: true` (blind summary: 2 passed, 1
  unsupported, 0 clean negatives), matching the docstring.
- Local checks run in this review: `python3 -m unittest discover -s tests -t .`
  → `Ran 849 tests`, `OK (skipped=11)`;
  `tests.test_release_artifacts tests.test_deploy_manifests` → 50 tests OK
  (1 skipped); `tests.test_deploy_manifests` (24), `tests.test_release_artifacts`
  (26); `tests.test_pin_drift` passed; `node --version` v24.22.1.
- Console `npm ci`/build/typecheck/unit tests: not run here (`node_modules`
  absent).

## 4. Verdict

**CHANGES REQUIRED** — 2 High (P-01, P-02), 6 Medium (P-03..P-08), 4 Low
(P-09..P-12). Fix P-01 through P-08 and record the re-review.
