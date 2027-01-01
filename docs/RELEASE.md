# Cerebrus — AEGIS release engineering

Date: 2026-12-31. Scope: V2-06 (deployment, browser E2E, release artifacts).
This file defines how releases are built, signed, verified, rolled back and
restored.

**Verification status (2027-01-01):** base `b0c8565` evidence below stays base-only. The V3 Wave 1 implementation head `fb31356` (draft PR #8) passed GitHub Actions CI [53009034862](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034862) (all 11 jobs) and Security [53009034779](https://github.com/knarayanareddy/Cerebrus/actions/runs/53009034779); see `docs/reviews/v3-wave-1-ci-verification.md`. The verified V3 Wave 2 code snapshot is tree `ae8faad1` at head `1f3d3b64` (local `b4b80d18`), which passed CI run `53143927342` (all 11 jobs) and Security run `53143927358` (4 jobs); documentation-only commits keep Wave 2 code unchanged; later V4 commits modify code and are not covered by that CI snapshot (see `docs/ROADMAP_V4.md` and V4 review records), and branch head/run IDs are in branch history. Base-commit evidence: GitHub Actions CI run
[52787951375](https://github.com/knarayanareddy/Cerebrus/actions/runs/52787951375)
passed all 11 jobs, including Docker images, Compose smoke, Kind smoke, PostgreSQL
tests, native-crypto parity, console build/test and Playwright E2E. Security runs
[52787951753](https://github.com/knarayanareddy/Cerebrus/actions/runs/52787951753)
(push) and [52955145272](https://github.com/knarayanareddy/Cerebrus/actions/runs/52955145272)
(schedule) passed. The scheduled live-adapter run
[52950928832](https://github.com/knarayanareddy/Cerebrus/actions/runs/52950928832)
was green only because no secrets were configured; its log reports
`No live adapter secrets configured; skipping live checks.` The release workflow
has no runs yet and no tagged release exists. Verified locally earlier: release
build/verify/tamper detection (signed and public-key paths), deterministic
tarball, SBOM structure and clean-install blind reproduction. **Local VM caps:**
Docker/kind, Playwright browser E2E, live provider/GitHub/Neo4j checks and real-host
drills are not verified locally; CI is the recorded verification path for the
deployment/E2E jobs. Needs a real host: upgrade, rollback, backup and restore
drills (§5) and the release workflow signing/attestation run. Residual risks stay
open until those runs and drills are recorded.

## 1. Versioning

- Release versions are tags `vMAJOR.MINOR.PATCH` (for example `v2.0.0`); pre-releases
  may add `-rc.N` (for example `v2.0.0-rc.1`). The exact accepted grammar is
  `^v\d+\.\d+\.\d+(?:-rc\.\d+)?$`: the leading `v` is required, and forms such as
  `2.0.0`, `v1.2` or `v1.2.3junk` are rejected by `scripts/build_release.py`,
  `scripts/render_release_notes.py` and the release workflow's version step.
- `v1.0` is the frozen baseline. The v2 work is built on the
  `freebuff/186f5358ba4d2835c4843a04` branch until merged to `main`.
- A release manifest records the exact commit, file count and artifact hashes.
  The archive contains only files tracked at `HEAD`. A working tree with
  uncommitted tracked changes **or** untracked non-ignored files is refused
  unless `--allow-dirty` is passed (never pass it in CI); untracked files are
  recorded in the manifest and never packaged.
- Contract changes that alter trust semantics need an ADR and a version bump
  (see `AGENTS.md` rule 8).

## 2. Release artifacts

`scripts/build_release.py --version VERSION --out DIR --key KEY` writes:

| File | Purpose |
|---|---|
| `cerebrus-aegis-<version>.tar.gz` | Deterministic source archive (sorted entries, mtime 0, uid/gid 0, tracked files only, no `.tools`, `node_modules`, `.env`, keys or caches) |
| `sbom.cdx.json` | CycloneDX 1.5 SBOM: application component with tarball hash, every packaged file with SHA-256, Go modules (`controlplane/go.mod`), npm packages (`console/package-lock.json`, `tests/e2e/package-lock.json`; scoped names percent-encoded), Docker base images with their parsed source file, and a dependency graph from the root to all package components |
| `manifest.json` | Version, commit, dirty flag, `untracked_files`, artifact hashes/sizes, SBOM reference, signing metadata, verification commands |
| `manifest.sig` | `ed25519:<hex>` signature over canonical JSON of `manifest.json` (with `--key`) |
| `release-key.json` | Public key metadata used to verify the signature (convenience copy, **not** a trust anchor) |
| `SHA256SUMS` | SHA-256 checksums of the tarball, SBOM, manifest, and (when signed) `manifest.sig` and `release-key.json` |

Reproducibility: the tarball is always deterministic. The SBOM and manifest
contain build timestamps; set `SOURCE_DATE_EPOCH` to pin them so repeated
builds of the same commit are byte-identical. Without it, SBOM and manifest
bytes differ per build.

The Python core stays standard-library only; the SBOM builder and clean-install
check do not add runtime dependencies.

### Verification and trust model

`release-key.json` ships inside the release directory. It proves only that the
release is **self-consistent**; anyone who replaces the artifacts can replace
the key and signature too. To verify authenticity, get the release public key
out-of-band (repository release notes, signed announcement, or pinned file)
and pass it with `--public-key`:

```bash
# External verifier: trusted public key from an out-of-band source (JSON or hex)
python3 scripts/build_release.py --verify dist/release --public-key release-pubkey.json
# Signer / CI only: private signing key
python3 scripts/build_release.py --verify dist/release --key release.key
# Self-consistency check only (NOT authenticity; result is labeled trusted_key=false)
python3 scripts/build_release.py --verify dist/release --allow-bundled-key
# Unsigned self-consistency check only (fails by default; labeled trusted_key=false)
python3 scripts/build_release.py --verify dist/release --allow-unsigned
python3 scripts/check_clean_install.py --artifact dist/release
```

`--verify` without `--public-key`, `--key`, or `--allow-bundled-key` fails
closed for signed releases. **Unsigned manifests also fail closed by default**,
including when `--public-key` or `--key` is supplied (a trusted key cannot
authenticate an unsigned release). Only the explicit `--allow-unsigned` flag
permits checking an unsigned set for self-consistency; the result reports
`trusted_key: false` and a warning that it is NOT verified against a trusted
key. `--public-key` accepts a JSON key document (`scheme: ed25519`,
`public_key`, optional `key_id`), a hex file, or a hex string; when the key
document has a `key_id`, the manifest `signing.key_id` must match. The verify
output reports `signed`, `trusted_key` and `key_id`. A malformed bundled key
returns a JSON error with exit code 1, not a traceback. `check_clean_install.py` extracts
the tarball into a fresh temporary directory with no repo-local tooling and
runs `python3 -m aegis --help`, the deterministic benchmark (`--tracks blind`)
with its expected summary, and a small unit-test subset. Use `--quick` to skip
the unit subset.

### Signing

- Release signing uses the existing `aegis.crypto` Ed25519 key file (JSON,
  mode 0600) or an HMAC hex key. Ed25519 is the expected release scheme.
- In CI the key is stored only as the repository secret
  `AEGIS_RELEASE_SIGNING_KEY`. The workflow writes it to `$RUNNER_TEMP` with
  mode 0600, signs, and removes it in an `if: always()` step. It is never
  printed or committed.
- The workflow fails closed when the secret is missing. Do not publish an
  unsigned release.
- Key rotation: add the new public key to the release notes and repository
  out-of-band, keep old public keys for verifying old manifests, and re-sign
  only new releases. Old manifests stay valid with their recorded key id.

### SBOM and provenance

- `sbom.cdx.json` is generated on every build and included in `SHA256SUMS` and
  the draft release.
- `.github/workflows/release.yml` attests the tarball with
  `actions/attest-build-provenance` (pinned commit) and uploads all artifacts.
- GitHub Actions are pinned to full commit SHAs. Workflows keep top-level
  `permissions: contents: read`; the release job asks for `contents: write`
  only to create a **draft** release, plus `id-token`/`attestations` write for
  provenance.
- Release notes are rendered per release from `docs/releases/TEMPLATE.md` by
  `scripts/render_release_notes.py` into `$RUNNER_TEMP/release-notes.md`
  (version, commit, CI run link). `docs/RELEASE.md` is the process guide and
  is not used as the draft release body.

## 3. Release checklist

1. Confirm `docs/ROADMAP_V2.md` wave status and that no acceptance check for the
   shipped items is open. Update `README.md` verification status and test counts.
2. Run the full local check: `python3 -m unittest discover -s tests -t .`
   (PostgreSQL tests too when `.tools/venv` exists), Go tests under
   `controlplane/`, console `npm run typecheck && npm test && npm run build`.
3. Push a tag `vX.Y.Z` (or run the Release workflow with `workflow_dispatch`).
   CI runs Python tests, builds the console, builds and verifies the release
   artifact, runs the clean-install check, renders draft release notes, attests
   provenance and creates a **draft** GitHub release. Untrusted tag/input
   values reach the shell only through step `env:` variables; no `${{ }}`
   expression is interpolated inside a `run:` block.
4. Review the draft release: artifacts, SBOM, manifest, signature, CI run
   links, and the "Unverified items" section of the rendered notes. A human
   publishes the draft; AEGIS never publishes or deploys.
5. Record the verification evidence (CI run links, unverified items) in the
   draft release notes before publishing.
6. Refresh `docs/pinned-sources.lock` and run `scripts/check_pin_drift.py` so
   upstream baselines match the release date.

## 4. Deployment verification

### Compose smoke (CI job `compose-smoke`)

`python3 scripts/compose_smoke.py` starts from a clean checkout in `deploy/`:
it refuses to overwrite an existing `.env` or `secrets/operator.key`, generates
throwaway local passwords and an Ed25519 key, runs
`docker compose up -d --build`, waits for `/healthz` and the console, logs in as
the bootstrap admin, calls `/api/v1/engagements`, then runs
`docker compose down -v` and removes the generated files. All published ports
bind to loopback (`127.0.0.1`). The CI job builds `console/dist` first because
the control-plane image copies it. The CI job passed on `b0c8565` (run 52787951375);
it was not run in the local development VM (no Docker daemon).

### Kind smoke (CI job `kind`)

`python3 scripts/kind_smoke.py` builds the control-plane and worker images,
loads them into a throwaway kind cluster, creates the out-of-band
`aegis-secrets` Secret, applies `deploy/k8s/overlays/kind` (which points the
Deployments at the local `:ci` images), waits for both rollouts and probes
`/healthz` through a loopback port-forward. The cluster is deleted unless
`--keep` is passed. The CI job passed on `b0c8565` (run 52787951375). Ingress/TLS
stays unverified because kind has no TLS ingress controller by default.

### Console E2E (CI job `e2e`)

`tests/e2e/` is a standalone Playwright package (`@playwright/test` pinned in
its own lockfile; `console/package.json` is unchanged). The suite starts
`tests/e2e/fake_controlplane.py`, a loopback-only stdlib server that serves
`console/dist` and implements the console API and SSE stream with fixture data.
Specs cover login, session reload, queueing runs, pause/resume/cancel,
approvals, remediation, retest, reload/replay, SSE reconnect with
`Last-Event-ID`, RBAC denial (UI and API 403/401), and both a desktop
(1280x800) and a mobile (390x844) viewport.

```bash
cd console && npm ci && npm run build
cd ../tests/e2e && npm ci && npx playwright install chromium && npm test
```

The CI Playwright E2E job passed all 40 tests on `b0c8565` (run 52787951375). The
local VM is not used as the browser-E2E verification record; the fake server
protocol itself is smoke-tested by `tests/test_release_artifacts.py`.

### Live adapter checks (scheduled workflow)

`.github/workflows/live-adapters.yml` runs `scripts/live_adapter_smoke.py`
nightly and on demand. The script checks only adapters whose credentials are
configured, performs read-only TLS-verified calls, never prints keys or
response bodies, and skips cleanly when nothing is configured.

Repository secret name → workflow environment variable:

| Repository secret | Environment variable | Adapter |
|---|---|---|
| `OPENAI_API_KEY` | `OPENAI_API_KEY` | OpenAI |
| `ANTHROPIC_API_KEY` | `ANTHROPIC_API_KEY` | Anthropic |
| `AEGIS_LIVE_GITHUB_TOKEN` | `AEGIS_GITHUB_TOKEN` | GitHub |
| `AEGIS_LIVE_NEO4J_URI` | `AEGIS_NEO4J_URI` | Neo4j |

All four come from repository secrets; do not use repository variables. The
Neo4j URI must not contain credentials (userinfo is rejected). Scheduled run
`52950928832` on `b0c8565` was green only because no secrets were configured; its
log reports `No live adapter secrets configured; skipping live checks.` Live
providers/GitHub/Neo4j remain unverified until a run executes with secrets.

### Native crypto CI check

The Python CI job installs a pinned test-only `cryptography` wheel and runs
`tests.test_crypto_native` plus the crypto/evidence tests, so the optional
native backend is exercised in CI (the Python job passed on `b0c8565`, run
52787951375). Locally, without the package, those parity tests skip and the
pure-Python backend remains the default.

## 5. Upgrade, rollback, backup and restore drills

These drills are the operator procedure. They were **not executed against a
running stack in this VM**; run and record them before a production claim.

### Upgrade

1. Back up first (below).
2. Check out the new tag, build images, and apply schema migrations. The
   control-plane image copies the whole `migrations/` directory and the Go
   entry point applies every `*.sql` file in sorted order (`0001_init.sql`,
   then `0002_job_fence.sql`, ...) when `AEGIS_MIGRATIONS_PATH` points at the
   directory (`/app/migrations` in the image and Kubernetes ConfigMap). A
   single-file `AEGIS_MIGRATIONS_PATH` override still works. Apply migrations
   before starting the new control plane/worker.
3. Start the new control plane and worker; confirm `/readyz`, login, queue a
   loopback lab run, and confirm findings/evidence from the previous version
   still render and verify (old signed evidence and state).
4. Keep the previous image tags and artifact so rollback is a tag change.

### Rollback

1. Stop the worker, then the control plane.
2. Restore the previous image tags/manifest. Do not downgrade a database that
   already has new-schema rows unless the migration is backward compatible;
   restore the pre-upgrade backup instead.
3. Start the previous versions and confirm `/healthz`, login, and read access
   to prior runs and evidence.

### Backup

- PostgreSQL: `pg_dump --format=custom --no-owner --dbname "$AEGIS_DATABASE_URL"`
  to encrypted storage; confirm the dump includes `documents`, `events`,
  `outbox`, `jobs`, `job_side_effects`, `outbox_deliveries`, `users`,
  `sessions`, `api_tokens`, `memories`, and the `schema_migrations` table.
- Evidence/runs volume: snapshot or copy the runs/evidence directory
  (`/data/runs`) while the worker is stopped, or use a filesystem snapshot.
- Operator key: back up the key file out-of-band with mode 0600, separate from
  the database. Losing it makes RoE/approvals/bundles unverifiable.

### Restore

1. Provision a clean PostgreSQL 16 + pgvector instance.
2. `pg_restore --no-owner --dbname "$AEGIS_DATABASE_URL" backup.dump`.
3. Restore the runs/evidence directory with the same ownership (uid 10001 in
   containers, or the host worker user).
4. Restore the operator key with mode 0600 on the worker host only.
5. Start the stack and verify: `/readyz`, login, a prior run manifest and its
   evidence bundle signature, a prior finding, and outbox lag returns to zero.

### Recorded drills

**Local SQLite drill recorded 2026-12-30T13:19:21Z (V2-15, after Round 1 fixes):**
`scripts/chaos_drill.py` ran 7/7 scenarios green on the Wave 4 working tree based
on commit `0693437` (CPython 3.13.16, Darwin arm64): reclaim storm with
concurrent workers (12/12 intents completed, 0 duplicate remote objects, 0 stale
writes), stale fence rejection, store close/reopen, clock-skew fencing, approval
expiry before execution and during an in-flight handler (one side effect, consumed
approval, replay/new actions after expiry blocked), SQLite + evidence +
signed-bundle backup/restore, and local forge / side-effect-ledger duplicate
guard. Details and exact evidence are in `docs/DRILLS.md`; scale numbers are in
`docs/BENCHMARKS.md`. Tests:
`/opt/homebrew/bin/python3.13 -m unittest tests.test_scale_chaos` (4 tests, OK).

**Cap (unverified locally):** the recorded drill is local SQLite/files/git only.
GitHub Actions CI run `52787951375` on `b0c8565` passed Docker images, Compose
smoke, Kind smoke, PostgreSQL tests and Playwright E2E; Security runs passed. Still
unverified: live host upgrade/rollback/backup/restore drills, live PostgreSQL
multi-worker scale drills beyond CI tests, remote GitHub draft-PR idempotency
against a real test repository, live providers/Neo4j/tool binaries and the release
workflow (no runs yet). No tagged release exists, so the per-tag checklist and
rollback drill (sections 3 and 5 above) still need to be executed and recorded for
each tag on a real host or CI before any production claim. Record for each tagged
release: date, operator, backup size and restore time, verification commands and
outcomes, and any deviation.

## 6. Known limitations and honest labels

- GitHub Actions CI verified Docker image builds, Compose smoke, kind smoke,
  PostgreSQL tests and Playwright E2E on `b0c8565` (run 52787951375). They are
  **not verified in the local VM**; workflows and scripts are no longer structural
  only, but live providers/GitHub/Neo4j checks (live-adapter run 52950928832 was
  skipped without secrets) and the release workflow (no runs yet) remain unverified.
- The bundled PostgreSQL manifest is for evaluation; use managed PostgreSQL
  with TLS, backups and HA for production.
- No TLS is configured in Compose or Kubernetes manifests; terminate TLS at the
  ingress or a service mesh. `deploy/tls/` has a structural nginx example that was
  not tested against a live nginx/certificate in this VM.
- V2-13 delivered local-account TOTP MFA, short-lived single-use SSE stream
tickets (the console never puts tokens in URLs) and protected `/metrics`, plus
  operator-driven retention (`scripts/retention_job.py`) and key-rotation
  (`scripts/rotate_keys.py`) tooling with `docs/OPERATIONS.md`. Still open: external
  OIDC/SAML federation, multi-replica shared ticket/MFA-challenge store, built-in
  retention scheduling, multi-customer hosting on one deployment, and live
  PostgreSQL/nginx/backup/rollback/key-rotation drills (unverified here).
- Release signatures prove the manifest was signed by the release key; they do
  not make storage tamper-proof. The bundled `release-key.json` is not an
  authenticity anchor; verify with a public key obtained out-of-band.
