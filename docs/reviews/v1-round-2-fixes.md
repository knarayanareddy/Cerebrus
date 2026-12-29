# v1.0 round 2 — fix record

Date: 2026-12-29. Sources: `v1-round-2-security.md`, `v1-round-2-assurance.md`,
`v1-round-2-product.md`.

## Security

| ID | Finding | Fix | Verification |
|---|---|---|---|
| S2-H-1 (High) | Any authenticated non-admin (including viewer) could mint an API token with an arbitrary `tenant:<id>` scope, bypassing tenant isolation | `controlplane/internal/api/auth_handlers.go` (`handleCreateToken`): non-admin callers are rejected with `403 FORBIDDEN` when any requested scope starts with `tenant:`. Admins can still provision tenant-scoped tokens; non-admins can still mint role-reducing tokens for their own tenant. README, `docs/THREAT_MODEL.md` row 15 and `console/src/views/Admin.tsx` now say tenant selection in token scopes is admin-only. Console rebuilt | New Go test `TestNonAdminCannotMintTenantToken` (`controlplane/internal/api/api_test.go`): viewer session cannot read tenant-b finding (404), viewer and operator tenant-token requests return 403, sessions remain tenant-bound, and a non-admin own-tenant role-reducing token still works (201, cannot read tenant-b). `go test ./...`, `go vet ./...`, `go build ./...` OK; console typecheck/test/build OK (8 tests) |

Security Low/optional notes (recorded, not required): worker run `out_dir` not confined to
`--out-root` (not API-reachable; database trusted); remediation does not check
`source_asset == finding.asset` (edits only a temp copy; retest goes through the signed
RoE and broker); worker handlers lack defense-in-depth tenant assertions (Go validates
tenancy before enqueue; database trusted); EvidenceStore shared-blob mode collision fails
closed with no plaintext leak; round-1 fix record test filenames corrected (below).

## Assurance

| ID | Finding | Fix | Verification |
|---|---|---|---|
| A2-M-1 (Medium) | Console browser-verification status contradicted itself across README, console/README and the fix record | README status row and `console/README.md` "Verified in this environment" now state the honest partial browser session (login, Dashboard, New run via form with job polled to `DONE`/run `COMPLETED` exit 2, Findings list/detail with automation-only moves hidden, Agent tree after reload, Approvals/Admin render), the engagement-picker refresh fix (built/unit-tested, not re-clicked after rebuild), and what was not verified (approval/remediation/retest submission clicks, other screen sizes, click-coordinate offset in the remote browser tool) | Docs aligned with `v1-round-1-fixes.md` |
| A2-L-1 (Low) | Round-1 fix record cited non-existent test modules | `docs/reviews/v1-round-1-fixes.md` now cites real files: `tests/test_gateway_v2.py`, `test_specialists.py`, `test_cli_v2.py`, `test_proof.py`, `test_report_baseline.py`, `test_runner_v2.py`, `test_sandbox.py`, `test_retest.py`, `test_findings.py`, `test_skills.py`, `test_worker.py`, `test_pgstore.py`, `test_broker.py`, `test_policy.py` | `grep` shows no stale `_v1.py` test names |
| A2-L-2 (Low) | README said the two proof actions share "the same signed action hash" | README now says two distinct actions with distinct ids and action hashes (different canaries), each bound to its own strong approval | README Quickstart 3 |

## Product

| ID | Finding | Fix | Verification |
|---|---|---|---|
| P2-M-1 (Medium) | README test command used `npm --prefix console typecheck`, which fails | Changed to `npm --prefix console run typecheck` (and kept `ci`, `test`, `run build`) | Command verified: `npm --prefix console run typecheck` exits 0; `npm test`/`run build` pass |
| P2-M-2 (Medium) | `skills/README.md` sign example failed with `SKILL_KEY_MISMATCH` on the all-zero template and claimed any Ed25519 key works | Rewrote "Sign and verify": `skill sign` requires a key matching the manifest `publisher_public_key` (sign your own pack with your public key in `skill.json`); the shipped template is signed via `scripts/sign_example_skill.py`, which writes a signed copy plus `.pub`/`.trusted_keys.json`; `skill sign --help` states the key-matching rule and exit codes | `scripts/sign_example_skill.py` flow rechecked in round 2; CLI help updated and checked |
| P2-M-3 (Medium) | New-command `--help` omitted exit codes and pause/cancel/resume behavior | Added descriptions and exit-code epilogs to `remediate` (0/5/3/6), `retest` (0/5/3/1), `prove execute` (0/5/3/6), `skill verify` (0/3/1), `skill sign` (0/5), and pause/cancel/resume (writes `<out>/.control.json`; scan exits 7/4; resume needs same `--run-id`/`--out`) | `python3 -m aegis <cmd> --help` output checked for each; README exit notes updated to include the `3` invalid/denied RoE case |
| P2-M-4 (Medium) | Console browser status contradictory | Fixed with A2-M-1 | Docs aligned |
| P2-M-5 (Medium) | `THIRD_PARTY_NOTICES.md` named a distroless/alpine control-plane runtime base, but the Dockerfile uses `debian:bookworm-slim` | Notices now list `golang:1.23-bookworm` (build) and `debian:bookworm-slim` (runtime, Debian DFSG), and the console Dockerfile stages `node:22-alpine` / optional `nginxinc/nginx-unprivileged` | Matches `deploy/docker/controlplane.Dockerfile` and `console.Dockerfile` |
| P2-L-1 (Low) | Malformed bullet in `skills/examples/README.md` | Fixed | File read |
| P2-L-2 (Low) | `.gitignore` missed `<out>.trusted_keys.json` | Added `*.trusted_keys.json` | `.gitignore` |
| P2-L-3 (Low) | README called the skills example "signed"; lab/pinned-sources had v0.1 labels | README layout now says "Example unsigned skill-pack template"; `labs/vulnerable_app/app.py`, its README and `docs/pinned-sources.lock` updated to v1.0 | Grep |
| P2-L-4 (Low) | `console/README.md` test comment named one test file | Comment now `node --test tests/*.test.ts`; README also documents the rebuilt engagement-picker refresh | File read |
| P2-L-5 (Low) | No sample Prometheus scrape config | Added `deploy/observability/prometheus-scrape.example.yaml` (`scrape_configs` job `aegis-controlplane`, `/metrics`, target `aegis-controlplane:8080`) and linked it from `deploy/README.md` | File added; YAML parses (structural check) |

## Verification (2026-12-29, after round-2 fixes)

- Go: `go test ./...`, `go vet ./...`, `go build ./...` — **OK** (including the new
  `TestNonAdminCannotMintTenantToken`; api 2.3 s, auth cached).
- Console: `npm run typecheck`, `npm test` (**8 tests OK**), `npm run build` — **OK**
  (rebuilt `console/dist` after the Admin wording and App.tsx refresh changes).
- Python focused suites (`tests.test_cli_v2`, `tests.test_skills`,
  `tests.test_report_baseline`, `tests.test_deploy_manifests`) — **70 tests OK**.
- CLI `--help` checked for `remediate`, `retest`, `prove execute`, `skill verify`,
  `skill sign`, `pause`/`cancel`/`resume`.
- Full Python suite, PostgreSQL suites, integration/full-stack smokes and round-3 review
  follow in the final verification pass.

## Remaining notes (not required)

- Worker `out_dir` confinement and defense-in-depth tenant assertions in worker handlers are
  optional hardening; documented above.
- EvidenceStore shared-blob mode collision: if the same plaintext is stored both encrypted and
  unencrypted in one engagement, reads/verify fail closed; no plaintext leak.
- Job leases have no fencing token; README now lists this limitation.
- Pure-Python crypto side-channel caveat, sandbox no-seccomp/kernel sharing, opt-in
  encryption with plaintext metadata, single-tenant default deployment, and unverified live
  services (LLM providers, GitHub, Neo4j, Docker, Kubernetes, browser driver) remain as
  documented in README/THREAT_MODEL.
- Console browser session remains partial as described; no additional browser run happened
  after the round-2 rebuild.
