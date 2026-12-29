# v1.0 round 3 — fix record

Date: 2026-12-29. Sources: `v1-round-3-security.md` (NO FURTHER REQUIRED CHANGES,
9/10), `v1-round-3-product.md` (NO FURTHER REQUIRED CHANGES, 9/10),
`v1-round-3-assurance.md` (FIX REQUIRED, 7/10).

## Required change

| ID | Finding | Fix | Verification |
|---|---|---|---|
| A3-H-1 (High, regression) | Round-2 label edit in `labs/vulnerable_app/app.py:1` (`v0.1` -> `v1.0`) changed the lab app SHA-256 to `fdc8912e…`, no longer matching pinned `LAB_APP_SHA256 = dc467da1e2b4a52915c804e8cddd267b2c6ebe9e594e569b3bc16b28c156e40b`; `prove prepare`/proof tests failed closed with `LAB_APP_HASH_MISMATCH` | Reverted `app.py` line 1 to its original text ("for AEGIS v0.1 tests") so the trusted pin stays unchanged. The lab README keeps the v1.0 label (only `app.py` is hashed). Did not edit `app.py` without updating the constant | `sha256(labs/vulnerable_app/app.py)` = `dc467da1e2b4a52915c804e8cddd267b2c6ebe9e594e569b3bc16b28c156e40b` = `LAB_APP_SHA256`; full Python suite `702 tests OK (skipped=8)` including `tests.test_proof` and `tests.test_tools_active` |

## Optional Low notes also fixed

- `skills/README.md`: the example script's public-key output is `<out>.publisher.pub`
  (`/tmp/aegis-skill.publisher.pub`), not `/tmp/aegis-skill.pub`; the trusted-file command
  was already correct. `scripts/sign_example_skill.py` docstring updated to match.
- `prove execute` help and README exit notes: exit `3` is only for an invalid/denied RoE;
  a denied proof action returns `6` (`EXIT_INCOMPLETE`) along with pending/not-proved.
- `THIRD_PARTY_NOTICES.md`: removed the duplicate `nginxinc/nginx-unprivileged` row (the
  console Dockerfile row already lists the optional runtime image).
- `docs/THREAT_MODEL.md` row 21: console wording now matches the README partial browser
  check.

## Final verification (2026-12-29, after round-3 fixes)

- `python3 -m unittest discover -s tests -t .` — **702 tests OK (skipped=8)**
  (154.6 s).
- `.tools/venv/bin/python -m unittest tests.test_pgstore tests.test_outbox
  tests.test_memory` — **43 tests OK** against real PostgreSQL 16.2 + pgvector 0.6.2.
- Go: `go test -count=1 ./...`, `go vet ./...`, `go build ./...` — **OK** (uncached).
- `.tools/venv/bin/python controlplane/scripts/integration_smoke.py` — **OK**.
- `.tools/venv/bin/python scripts/full_stack_smoke.py` — **OK**
  (`{"ok": true, "run_id": "run_30e774ec905c2d30a70f", "findings_total": 12,
  "validated": 12, "events": 61, "graph_nodes": 26}`).
- Console: `npm run typecheck`, `npm test` (**8 tests OK**), `npm run build` — **OK**
  (`console/dist` rebuilt with the engagement-refresh and admin-only tenant wording).
- `tests.test_deploy_manifests` — **24 tests OK** (included in the full suite; also run
  separately in round 2).
- CLI `--help` checked for `remediate`, `retest`, `prove prepare/execute`,
  `skill sign/verify`, `pause`/`cancel`/`resume`.

## Remaining notes (not required)

- Worker `out_dir` confinement and defense-in-depth tenant assertions in worker handlers;
  EvidenceStore shared-blob mode collision (fails closed, no plaintext leak); job leases
  lack a fencing token (README documents this).
- Pure-Python crypto side-channel caveat, sandbox no-seccomp/kernel sharing, opt-in
  evidence encryption with plaintext metadata, single-tenant default control-plane
  deployment, and unverified live services (LLM providers, GitHub, Neo4j, Docker,
  Kubernetes, browser driver) remain documented in README and THREAT_MODEL.
- Console browser session is partial as documented; no additional browser run happened
  after the round-2 rebuild.
- `labs/vulnerable_app/app.py` keeps its original v0.1 docstring because it is hash-pinned.
