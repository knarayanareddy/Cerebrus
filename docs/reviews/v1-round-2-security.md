# v1.0 round 2 — Security Architecture Review

Date: 2026-12-29
Reviewer: Security Architecture Reviewer (independent round 2)
Scope: `aegis/`, `controlplane/`, `console/`, `migrations/`, `deploy/`, `README.md`,
`docs/THREAT_MODEL.md`; verification of `docs/reviews/v1-round-1-security.md` findings.

## Rating and verdict

**Rating: 7/10. Verdict: FIX REQUIRED.**

All round-1 Security findings (S-H1, S-M1..M5, S-L1..L4) are fixed in code and covered by
tests, and the round-1 residual risks are now documented honestly. One new **High**
authorization flaw remains: any authenticated non-admin user (including a viewer) can mint
an API token with an arbitrary `tenant:<id>` scope, which defeats the control plane's
tenant isolation and allows reading or acting on another tenant's documents. Fix that
finding and this review can close. The Low items below are hardening/documentation notes.

## Required change

### H-1 (High): Any non-admin user can mint an API token for any tenant (tenant isolation bypass)

- **Where:**
  - `controlplane/internal/api/server.go:138` — `POST /api/v1/tokens` requires only
    `auth.PermRead` (all four roles, including `viewer`).
  - `controlplane/internal/api/auth_handlers.go:279-334` (`handleCreateToken`) — accepts
    `req.Scopes` after validating with `auth.EffectiveRole(targetUser.Role, req.Scopes)`;
    there is no check that a `tenant:` scope comes from an admin or matches the caller's
    tenant. A non-admin always creates tokens for `p.UserID` (`targetID := p.UserID`), so
    any user can request `scopes: ["viewer", "tenant:<victim>"]`.
  - `controlplane/internal/auth/auth.go:209-240` (`EffectiveRole`) — accepts any
    `tenant:<id>` scope for any user role.
  - `controlplane/internal/api/handlers.go:51-58` (`canSeeTenant`) — then trusts the
    resulting `p.TenantID` for every read/list/action route.
- **Proven reproduction (real PostgreSQL 16 + built Go control plane, loopback only):**
  1. Admin creates a `viewer` user `viewer1`.
  2. `viewer1` session `GET /api/v1/findings/fnd_tb` (a `tenant-b` document) → **404**
     (isolation holds before escalation).
  3. `viewer1` `POST /api/v1/tokens` with
     `{"name":"escape","scopes":["viewer","tenant:tenant-b"]}` → **201** with scopes
     `["viewer","tenant:tenant-b"]`.
  4. The new token `GET /api/v1/findings/fnd_tb` → **200**; `GET /api/v1/findings?
     engagement_id=eng_other` → **200** with the `tenant-b` finding. (With an
     `operator`/`approver` user the same token can also enqueue runs/remediation or
     approve/transition `tenant-b` actions.)
- **Impact:** Cross-tenant read of engagements, runs, findings, actions, approvals and
  events, and cross-tenant write/approval for roles above viewer. The tests in
  `controlplane/internal/api/api_test.go:766-850` only exercise tenant-scoped tokens minted
  by the admin token, so the non-admin path was not covered. README says the deployment is
  single-tenant in v1, but the token feature and threat-model row 14 ("Go non-admin exact
  tenant match") claim a tenant boundary that any authenticated user can bypass.
- **Required fix:** In `handleCreateToken`, reject any `tenant:` scope unless the caller is
  an admin (403 `FORBIDDEN` / 400 `INVALID_SCOPE`), and/or for non-admins pin the tenant to
  `p.TenantID` and reject requests that select a different tenant. Keep admins able to
  provision tenant-scoped tokens (existing `TestTenantIsolation` expectation). Add a Go test
  where a viewer/operator `POST /api/v1/tokens` with `tenant:tenant-b` is rejected and the
  old session still gets 404 for `tenant-b` documents. Update README/console Admin text
  ("may select a tenant" is admin-only).

## Round-1 findings verification

| ID | Status | Evidence |
|---|---|---|
| S-H1 | Fixed | `aegis/gateway.py:248-295` enforces `external_model_content` (`redacted` mandatory redaction for all providers, `none` blocks external providers and still redacts, any other value denied with `MODEL_CONTENT_POLICY_DENIED`); `aegis/cli.py:1124-1143` binds `plan --llm`/`triage --llm` to the signed RoE policy; `aegis/specialists.py:138-153` applies policy on specialists; tests pass (`tests/test_gateway_v2.py`, `test_specialists.py`, `test_cli_v2.py`) |
| S-M1 | Fixed | `Approval.tenant_id` in signed body; `aegis/broker.py:140,160,235-259` binds and filters tenant; `aegis/policy.py:290,479` rejects mismatched tenant; `create_approval` requires APPROVED RoE; atomic `consume_approval` (`aegis/pgstore.py:460-476`) enforced; `tests/test_broker.py`, `test_policy.py` pass |
| S-M2 + A-H1 | Fixed | `aegis/findings.py:711-872` re-reads both `proof.lab_demo` artifacts in the trusted layer and requires two distinct proof actions and actors, `impact_demonstrated is True`, `cleanup == "sandbox_destroyed"`, matching rule/asset/finding, recording actor distinct from creator and one of the proof actors; `tests/test_findings.py`, `test_proof.py` pass |
| S-M3 | Fixed | `proof.lab_demo` requires `finding_id` (`aegis/tools_active.py:332-343,507-514`); `ProofRunner` binds and checks it (`aegis/proof.py:113-114,185,281-289`); `FINDING_MISMATCH` tests pass |
| S-M4 + A-L1 | Fixed | `aegis/runner.py:671-694` verifies a signed baseline with the loaded key and returns `INVALID_BASELINE` (exit 5) on missing/wrong key or mismatch; `tests/test_report_baseline.py`, `test_cli_v2.py` pass |
| S-M5 | Fixed | `aegis/sandbox.py:673-682,724-746` rejects Docker `network="loopback"` with `DOCKER_LOOPBACK_UNSUPPORTED` and copies `host_workdir` for writable Docker mode; `tests/test_sandbox.py` pass |
| S-L1 | Fixed | `controlplane/internal/api/handlers.go:51-58` `canSeeTenant` makes empty-tenant docs admin-only; `api_test.go:766-850` covers it; runtime probe confirmed non-admin tenant-b token cannot read default/empty-tenant docs |
| S-L2 | Fixed | `runIDRe` validation in `handleGetRun` (`handlers.go:446-452`) and `handleRunControl` (`handlers.go:642-654`, before path use); Go tests pass |
| S-L3 | Fixed | `aegis/cli.py:995-1012` requires `--trust-key`/`--trust-file` unless `--allow-untrusted`; live check: `python3 -m aegis skill verify --dir skills/examples/aegis-baseline` exits **3** with `SKILL_TRUST_REQUIRED`; `tests/test_skills.py` pass |
| S-L4 | Fixed | `LAB_APP_SHA256` pinned (`aegis/tools_active.py:51`), required `source_sha256` must equal both asset hash and pinned constant (`tools_active.py:332-365`), and `ProofRunner` rejects mismatches (`aegis/proof.py:134-138,288`); tests pass |

Round-1 notes are documented honestly: pure-Python Ed25519/AEAD not constant-time
(`README.md:236-238`, `docs/THREAT_MODEL.md:78-79`, ADR-0011); namespace sandbox shares host
kernel / no seccomp / R0-R1 in-process (`README.md:239-240`, `docs/THREAT_MODEL.md:55,76-77`);
SSE `?token=` and unauthenticated aggregate `/metrics` (`README.md:243`,
`docs/THREAT_MODEL.md:63`); opt-in encryption with plaintext metadata
(`README.md:245`, `docs/THREAT_MODEL.md:67`); Docker/Kubernetes/providers/GitHub/Neo4j
unverified (`README.md:33-43`). Sandbox probe in this VM: `{'backend': 'unshare',
'isolated': True}`.

## Low / optional notes (not required to close)

1. **Worker run job `out_dir` confinement (`aegis/worker.py:369-376`).** The worker rejects
   `..` components but accepts absolute/relative paths outside `--out-root`; only the Go
   control plane generates `out_dir` (`runs/<run_id>`), and the database is a trusted
   boundary, so this is not reachable through the API today. For defense-in-depth, resolve
   `out_dir` and require it to be inside `self.out_root`.
2. **Remediation does not check the RoE scope or that `source_asset == finding.asset`**
   (`aegis/remediation.py:593-640`; `aegis/cli.py:713-740`; `aegis/worker.py:642-700`).
   Remediation only edits a temporary copy and runs tests in the sandbox; the caller is a
   local operator or an authenticated operator-role API user, and retest goes through the
   broker/`run_scan` with the signed RoE (so out-of-scope retests end `CANNOT_CONFIRM`).
   Still, passing the RoE/`ScopeMatcher` and requiring `source_asset == finding.asset` would
   keep the "policy before tools" story uniform.
3. **Defense-in-depth tenant assertions in worker handlers.** `_handle_remediate`,
   `_handle_retest`, `_handle_finding_transition` and `_handle_approve_action` load the
   target by id and do not assert `job["tenant_id"]` (or payload tenant) equals the
   finding/action/RoE tenant. Go validates tenancy with `loadDoc` before enqueueing and the
   database is trusted, so this is not an API-reachable bypass; an explicit check would make
   the worker safe against a compromised queue.
4. **Round-1 fix record test filenames are inaccurate.**
   `docs/reviews/v1-round-1-fixes.md` cites `tests/test_gateway_v1.py`,
   `tests/test_proof_v1.py`, `tests/test_baseline.py`, `tests/test_sandbox_v1.py`,
   `tests/test_cli_v1.py` and `tests/test_retest_v1.py`; those modules do not exist. The
   actual files are `tests/test_gateway_v2.py`, `test_proof.py`, `test_report_baseline.py`,
   `test_sandbox.py`, `test_cli_v2.py`, `test_retest.py` and `test_findings.py`. Correct the
   fix record so evidence maps to real tests.
5. **EvidenceStore shared-blob mode collision (correctness, fail-closed).**
   `aegis/evidence.py:189-199` skips writing if a content-addressed raw/redacted file
   already exists; if the same plaintext is stored first encrypted and later unencrypted
   (or vice versa) in one engagement, the artifact flag no longer matches the stored bytes
   and `verify()`/decrypt fails closed. No plaintext leak was found; worth a test or a
   per-mode filename/flag check in the assurance pass.
6. **Go API token scopes and console wording.** After fixing H-1, update
   `console/src/views/Admin.tsx:190-194,431-433` and README line 243 to say tenant
   selection in token scopes is admin-only, and keep the existing "tokens only reduce a
   role" wording.

## Checks run in this review

- Focused Python suites: `tests.test_broker test_policy test_findings test_proof
  test_gateway_v2 test_report_baseline test_sandbox test_skills test_cli_v2 test_e2e
  test_evidence_encryption test_tools_active test_worker test_specialists` —
  **288 tests OK** (63 s).
- Go control plane: `go -C controlplane test ./...` — **OK** (api 3.0 s, auth cached).
- Sandbox probe: `probe_sandbox()` → `backend=unshare, isolated=True`.
- Live skill verify check: exits 3 (`SKILL_TRUST_REQUIRED`) without a trust anchor.
- Live loopback reproduction of H-1 against real PostgreSQL 16 + built control plane
  (`pgserver`), described above.
- Not rerun here: full 702-test Python suite, PostgreSQL store/outbox/memory suites,
  full-stack smoke, console build/tests, Docker/Kubernetes/live providers (not available
  or not part of this security pass).
