# v1.0 round 3 — Security Architecture Review (final re-review)

Date: 2026-12-29
Reviewer: Security Architecture Reviewer (independent round 3)
Scope: verification of `docs/reviews/v1-round-2-security.md` required finding S2-H-1 and
the round-2 changes recorded in `docs/reviews/v1-round-2-fixes.md`; targeted scan of
round-2 edits.

## Rating and verdict

**Rating: 9/10. Verdict: NO FURTHER REQUIRED CHANGES.**

The round-2 High finding (non-admin token creation could select an arbitrary tenant scope)
is fixed in code, covered by a meaningful Go regression test, and reflected in the docs and
console. No new Blocker/High/Medium issue was found in the round-2 edits. The items in
"Optional notes" below are non-blocking hardening/documentation notes.

## S2-H-1 verification (High — tenant isolation bypass via token scopes)

- **Fix in code:** `controlplane/internal/api/auth_handlers.go` `handleCreateToken` rejects
  any requested scope that starts with `tenant:` after whitespace trim when
  `p.Role != auth.RoleAdmin`, returning `403 FORBIDDEN`
  (`controlplane/internal/api/auth_handlers.go:304-314`). The check runs before
  `auth.EffectiveRole` validation and before token creation. `EffectiveRole` still trims
  scopes and rejects unknown scopes (`controlplane/internal/auth/auth.go`), so
  whitespace/case variants cannot bypass the check (uppercase `TENANT:` is rejected as an
  unknown scope).
- **Intended behavior preserved:** admins can still provision tenant-scoped tokens (including
  for another user), and non-admins can still mint role-reducing tokens for their own
  tenant. Verified by the existing `TestTenantIsolation` and
  `TestEmptyTenantDocumentsAreAdminOnly`.
- **New regression test:** `TestNonAdminCannotMintTenantToken`
  (`controlplane/internal/api/api_test.go:795-851`): viewer session gets 404 for a
  `tenant-b` finding; viewer and operator `POST /api/v1/tokens` with `tenant:tenant-b`
  return 403; the viewer session remains tenant-bound; an operator role-reducing token
  (`scopes: ["viewer"]`) still succeeds (201) and cannot read the `tenant-b` finding.
  Run with `-count=1 -v`:
  `TestTenantIsolation`, `TestNonAdminCannotMintTenantToken`,
  `TestEmptyTenantDocumentsAreAdminOnly` all **PASS**.
- **Docs/UX aligned:** `README.md:243` and `docs/THREAT_MODEL.md` rows 15 say token scopes
  can only reduce a role and `tenant:<id>` token scopes are admin-only;
  `console/src/views/Admin.tsx:192-193` shows the same wording (console rebuilt by the
  main workstream; I did not rebuild or re-click the console).

## Checks run

- `PATH="$PWD/.tools/go/bin:$PATH" go -C controlplane test -count=1 ./...` — **OK**
  (`internal/api` 2.2 s, `internal/auth` 0.1 s).
- Focused Go tests for tenant isolation and token minting — **PASS** (listed above).
- Inspected round-2 edits: `auth_handlers.go`, `api_test.go`, `aegis/cli.py` help text
  changes, README/THREAT_MODEL/console README/Admin.tsx, THIRD_PARTY_NOTICES, skills README,
  `.gitignore`, `deploy/observability/prometheus-scrape.example.yaml`, deploy README.
- Round-2 changes outside the Go handler are comments/help text/docs/YAML and do not change
  authorization, policy, sandbox, proof, crypto or secret handling behavior. The scrape
  example targets `/metrics` as documented and notes the endpoint is unauthenticated.
- Not rerun here: full Python suite, PostgreSQL suites, console build/browser, Docker/K8s,
  live services (owned by the main verification pass).

## Optional notes (not required)

1. `docs/THREAT_MODEL.md` row 21 still says "Console not browser-tested in this VM; verify in
   your deployment", while README, `console/README.md` and the fix record now describe a
   partial browser click-through. Reword to "partially browser-tested; see README" if
   desired for consistency. Not a security defect.
2. Round-2 Low/optional notes remain documented residual items and are not API-reachable
   bypasses today: worker run `out_dir` not confined to `--out-root` (DB is trusted, only the
   control plane generates `out_dir`); remediation does not check
   `source_asset == finding.asset` (temp copy only; retest goes through the signed RoE and
   broker); worker handlers lack defense-in-depth tenant assertions (Go validates tenancy
   before enqueue); EvidenceStore shared-blob mode collision fails closed with no plaintext
   leak; job leases have no fencing token.
3. Residual limitations already documented in README/THREAT_MODEL remain: pure-Python crypto
   not constant-time, namespace sandbox shares the host kernel and has no seccomp, R0/R1
   tools run in-process, opt-in evidence encryption with plaintext metadata, SSE `?token=`
   may appear in proxy logs, `/metrics` unauthenticated aggregate data, single-tenant default
   deployment, unverified live providers/GitHub/Neo4j/Docker/K8s/browser driver.
