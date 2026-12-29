# v1.0 adversarial review loop — summary

Date: 2026-12-29. Scope: Cerebrus — AEGIS v1.0 extension on the v0.1 core, per
`docs/ARCHITECTURE_V1.md`. Reviewers: independent Security, Correctness & Assurance, and
Product & Open-Source personas. Records: `v1-round-1-*.md` through `v1-round-4-assurance.md`
and `v1-round-N-fixes.md`.

## Verdicts by round

| Round | Security | Assurance | Product | Outcome |
|---|---|---|---|---|
| 1 | 8/10 FIX REQUIRED (1 High, 5 Medium, 4 Low) | 6/10 CHANGES REQUIRED (2 High, 4 Medium, 5 Low/notes) | 5/10 FIX REQUIRED (2 Blocker, 4 High, 6 Medium, Low/notes) | All Blocker/High/Medium and assigned Lows fixed in round 1 (`v1-round-1-fixes.md`) |
| 2 | 7/10 FIX REQUIRED (1 High: non-admin token could select any tenant) | 8/10 FIX REQUIRED (doc consistency: console browser status, fix-record test names, proof hash wording) | 8/10 FIX REQUIRED (docs/help only: README npm command, skills sign docs, CLI help exit codes, console status, notices base image, Lows) | Fixed in round 2 (`v1-round-2-fixes.md`), including the Go tenant-token authorization fix and regression test |
| 3 | **9/10 NO FURTHER REQUIRED CHANGES** | 7/10 FIX REQUIRED (1 High regression: lab app docstring edit broke pinned `LAB_APP_SHA256`) | **9/10 NO FURTHER REQUIRED CHANGES** | Regression fixed in round 3 by restoring the original `app.py` docstring so the pin is unchanged; Low doc fixes applied (`v1-round-3-fixes.md`) |
| 4 | — | **9/10 NO FURTHER REQUIRED CHANGES** | — | Loop closed: all three personas have no required changes remaining |

## What the loop changed (highlights)

- **Security:** tenant-bound signed approvals; trusted proof-upgrade checks (`record_proof`
  re-reads two independent proof artifacts); proof actions bound to finding and pinned lab
  app hash; Docker sandbox loopback rejection/writable copy; signed baseline verified on
  `run`; skill verify requires a trust anchor by default; RoE `external_model_content`
  enforced in the model gateway and CLI specialists; Go tenant isolation hardened
  (empty-tenant admin-only, `{id}` validation, non-admin `tenant:` token scopes rejected
  with 403 and a regression test).
- **Assurance:** worker honors payload `encrypt_evidence`; single shared evidence root;
  retest environment comparison and source-digest checks owned by `FindingService`; job
  leases/heartbeat/reclaim/retry plus `GET /jobs/{id}` and stale `from_status` rejection;
  automation-only transitions return `409 TRANSITION_REQUIRES_AUTOMATION` and are hidden in
  the console; unique atomic temp writes; round-1/2 fix records cite real test files.
- **Product:** README rewritten for v1.0 with honest tested vs fake-tested vs not-verified
  status and copy-paste quickstarts; AGENTS, charter, threat model, upstream mapping,
  licence decision, provenance, review process updated; `THIRD_PARTY_NOTICES.md`, ADRs
  0010–0013, skills/example/deploy docs added; version 1.0.0 consistent; `.gitignore`
  covers env/secrets/trust files; console New Run form, Admin users/tokens view, job
  status polling, automation-only transition hiding; engagement picker refresh fix;
  Prometheus scrape example; CLI `--help` exit codes and pause/cancel/resume notes.

## Final verification (2026-12-29, after round-3 fixes)

- `python3 -m unittest discover -s tests -t .` — **702 tests OK (skipped=8)**.
- `.tools/venv/bin/python -m unittest tests.test_pgstore tests.test_outbox tests.test_memory`
  — **43 tests OK** against real PostgreSQL 16.2 + pgvector 0.6.2 (`pgserver`).
- Go control plane: `go test -count=1 ./...`, `go vet ./...`, `go build ./...` — **OK**
  (includes `TestNonAdminCannotMintTenantToken`, `TestTenantIsolation`,
  `TestEmptyTenantDocumentsAreAdminOnly`).
- `.tools/venv/bin/python controlplane/scripts/integration_smoke.py` — **OK** (Go +
  PostgreSQL).
- `.tools/venv/bin/python scripts/full_stack_smoke.py` — **OK**
  (`{"ok": true, "findings_total": 12, "validated": 12, "events": 61, "graph_nodes": 26}`).
- Console: `npm run typecheck`, `npm test` (**8 tests OK**), `npm run build` — **OK**
  (`console/dist` current).
- `tests.test_deploy_manifests` — **24 tests OK** (included in the full suite).
- Round-4 Assurance confirmation: pinned lab hash matches, `tests.test_proof
  tests.test_tools_active` 27 tests OK, CLI help and Low doc fixes verified.

## Remaining documented notes (not required changes)

- Pure-Python Ed25519/ChaCha20-Poly1305 are RFC-vector tested but not constant-time.
- OS namespace sandbox shares the host kernel and has no seccomp; R0/R1 tools run in-process.
- Evidence encryption at rest is opt-in; metadata, reports and stores remain plaintext with
  owner-only permissions; no key rotation/retention job.
- Worker `out_dir` confinement and defense-in-depth tenant assertions in worker handlers are
  optional hardening; EvidenceStore shared-blob mode collision fails closed with no
  plaintext leak; job leases have no fencing token (README documents this).
- Control plane is single-tenant `default`; `tenant:<id>` token scopes are admin-only; SSE
  `?token=` may appear in access logs; `/metrics` is unauthenticated aggregate data.
- Console browser session was partial: login, Dashboard, New run via form (job `DONE`, run
  `COMPLETED` exit 2), Findings list/detail with automation-only moves hidden, Agent tree
  after reload, Approvals/Admin render. Approval/remediation/retest submission clicks,
  other screen sizes, and the rebuilt engagement-picker refresh were not re-clicked.
- Live external services were not tested here (no keys/servers/driver): LLM providers,
  GitHub draft PR, Neo4j sync and OTLP export are tested against loopback fakes or fakes in
  tests; Docker images, Compose and Kubernetes manifests are structurally validated only.
- `labs/vulnerable_app/app.py` keeps its original v0.1 docstring because it is hash-pinned.
- Console remote-browser tool clicks on table links had a coordinate offset; JS/hash
  navigation worked. Re-check in a normal browser during deployment.

No changes were committed or pushed; all work is in the working tree.
