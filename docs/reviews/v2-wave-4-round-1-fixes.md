# Cerebrus — AEGIS v2 Wave 4 — Round 1 fixes

Date: 2026-12-30. Inputs: `v2-wave-4-round-1-security.md`,
`v2-wave-4-round-1-assurance.md`, `v2-wave-4-round-1-product.md` (all
`CHANGES REQUIRED`). This record lists the disposition of each finding before
Round 2.

## Security

- **SEC4-1 (High) — proof harness not bound to finding rule/class: fixed.**
  Harness declarations bind to allowed rule classes; `proof.harness` refuses a
  harness that is not allowed for the finding's rule/class, and tests cover the
  mismatch refusal.
- **SEC4-2 (Medium) — secret scanner skipped key-like extensions: fixed.**
  `scripts/scan_secrets.py` scans all text extensions including key/cert/config
  files and detects PEM blocks; new tests cover `.pem`/`.key`.
- **SEC4-3 (Medium) — broad substring allowlist: fixed.** Value-substring
  allowlisting replaced by exact allowed values/fixtures; generic secrets that
  contain a marker string are still reported.
- **SEC4-4 (Medium) — reverse proxy collapsed client identity: fixed.**
  `AEGIS_TRUSTED_PROXY_CIDRS` enables explicit trusted-proxy handling so
  rate-limiting and audit identity use the forwarded client IP only from trusted
  proxies; untrusted headers are ignored. Tests cover trusted and untrusted cases.
- **SEC4-5 (Medium) — unbounded SSE tickets/MFA challenges and limiter reset:
  fixed.** Outstanding tickets and MFA challenges are bounded per principal and
  overall, are pruned/expired, and login rate-limit state is not reset before
  challenge issuance; tests cover the bounds.
- **SEC4-6 (Medium) — plaintext TOTP seeds: fixed.** `migrations/0004_identity.sql`
  stores AES-256-GCM encrypted seeds using `AEGIS_MFA_KEY`; enrollment/verify use
  the encrypted value and docs state the key-management cap.

## Assurance

- **ASSUR4-1 (High) — retention plan could delete shared blobs: fixed.**
  `retention_plan` fails closed when any in-scope metadata is corrupt or a
  symlink, and does not propose deletion of raw/redacted blobs still referenced.
  Reproduced shared-blob/corrupt-artifact cases are covered by tests.
- **ASSUR4-2 (High) — secret scan/full suite failed on review record: fixed.**
  The literal PEM marker was removed from prose; SEC-002 narrowly records the
  round-1 security review with expiry 2027-12-31. Secret scan and the full suite
  pass on the staged tree.
- **ASSUR4-3 (Medium) — generated regression test only checked text: fixed.**
  Supported fixers generate behavioral regression tests that fail on the
  unpatched tree and pass after the patch; at least one supported fixer has a
  fail-before/pass-after test. Import-time side-effect targets fail closed and
  are documented as a residual.
- **ASSUR4-4 (Medium) — PatchSpecialist proposals not sandbox-tested: fixed.**
  Accepted advisories are applied only to an isolated temporary worktree copy and
  must pass sandboxed compile/test commands (`network=none`, read-only sandbox);
  failure or missing worktree records `REJECTED`/`SPECIALIST_SANDBOX_*`. Tests
  cover accepted, rejected, missing-worktree and sandbox-failure paths.
- **ASSUR4-5 (Medium) — chaos expiry scenario only checked before execution:
  fixed.** The scenario now expires approval during execution and verifies no
  side effect completes; chaos matrix is 7/7.
- **ASSUR4-6 (Medium) — viewer token still in URL / docs advertise `?token=`:
  fixed.** Viewer uses a login/cookie flow and no longer puts its token in the
  URL; the console obtains SSE tickets from `POST /api/v1/events/ticket` and
  `?token=` on the stream is rejected with `401 TOKEN_IN_QUERY_FORBIDDEN`.
- **ASSUR4-7 (Medium) — SSE ticket/MFA fallback secret was time-based: fixed.**
  Random secrets use `secrets.token_urlsafe`/`secrets.token_bytes`; no
  time-based fallback remains for ticket or challenge values.
- **ASSUR4-8 (Low) — MFA confirm/enroll state update not atomic: fixed.**
  Confirm uses the atomic conditional `AdvanceUserMFAStep` before `SetUserMFA`
  (disable also uses the guard). Sequential replay after success is rejected with
  409 `MFA_ALREADY_ENABLED`/`MFA_NOT_ENABLED` and leaves state unchanged; a
  same-step race returns `MFA_CODE_REPLAYED`. Added Go test
  `TestMFAConfirmAndDisableReplayIsRejected` covering confirm/disable replay, state
  once, and the atomic step guard (wording updated in Round 2).
- **ASSUR4-9 (Low) — fuzz error classification narrower than documented: fixed in
  Round 2 by narrowing the policy to the implementation.** Scope/MCP fail closed by
  return values, not documented exceptions, so any uncaught target `Exception` is a
  crash; `RecursionError` is handled as interpreter resource exhaustion. Added
  tests for malformed inputs returning without a crash and an unexpected
  `RuntimeError` writing a crash record. The Round 1 wording claiming agreement was
  premature.
- **ASSUR4-10 (Low) — scale duplicate metric counted attempts: fixed.**
  `duplicate_completions` was renamed to `extra_attempts` (extra attempts, not
  duplicate completions), with the reclaim duplicate-object check kept separate and
  tests asserting the old field is absent.
- **ASSUR4-11 (Low) — pre-Wave-4 `proof.harness` compatibility missing: fixed in
  Round 2.** Added frozen `tests/fixtures_compat/wave3_proof_harness.json` (no
  `contract_version`), a test asserting `PROOF_CONTRACT_VERSION_INVALID`, and
  fail-closed tightening policy in `docs/SUPPLY_CHAIN.md` §4 and
  `tests/fixtures_compat/README.md`. The Round 1 claim of existing compatibility
  coverage was incorrect.
- **ASSUR4-12 (Low) — stale docs after Wave 4: fixed.** README, ROADMAP,
  EXPERTS, THREAT_MODEL, PRODUCT_CHARTER, EVALUATION, UPSTREAM_MAPPING and
  RELEASE were updated for Wave 4 scope and caps.

## Product

- **PROD4-1 (Medium) — docs contradicted published result and AST scanner: fixed.**
  EVALUATION/README/UPSTREAM_MAPPING now describe the clean published local smoke
  result (see `releases/benchmarks/README.md` for exactly which file, commit, and
  hash), nine regex rules plus four `AEGIS-AST-*` rules, and Wave 3/4 fixture
  status.
- **PROD4-2 (Medium) — exception registry not wired to dependency/image scans and
  severity policy disagreed: fixed.** `scripts/check_exceptions.py` validates the
  registry and writes/checks Trivy ignore policy; CI/security workflows and
  `docs/SUPPLY_CHAIN.md` use the same severity policy.
- **PROD4-3 (Medium) — frozen filename claimed base commit but was dirty: fixed.**
  The dirty `v2.0.0-rc.0` snapshot was removed. Result schema now requires
  `provenance` (`source_commit`, `dirty`, runner/schema SHA-256, scanner ruleset
  version); `publish_result.py` refuses dirty/unknown/mismatched provenance, and
  the clean-tree result is a new immutable file under `releases/benchmarks/`.
- **PROD4-4 (Medium) — review artifact broke secret scan/tests: fixed.** Same
  fix as ASSUR4-2; secret scan reports 0 findings and the full suite passes.
- **PROD4-5 (Medium) — release limitations still described V2-13 as future:
  fixed.** `docs/RELEASE.md` section 6 now lists delivered Wave 4 controls
  (TOTP MFA, SSE tickets, retention/rotation scripts) with single-replica/
  in-memory and unverified-live caps, and still-open OIDC/SAML, multi-customer
  hosting and live drills.
- **PROD4-6 (Low) — stale environment and coverage baselines: fixed.** README
  environment states macOS/Darwin arm64; coverage thresholds/justifications and
  `docs/SUPPLY_CHAIN.md` record the measured local run (api 74.87%, auth 87.7%).
- **PROD4-7 (Low) — README onboarding omitted Wave 4 commands: fixed.** README
  Tests section adds `publish_result.py --check`, fuzz, secret/exception scans,
  chaos/scale, Go coverage check, and links to the Wave 4 docs.
- **PROD4-8 (Low) — historical baseline tables misread as current: fixed.**
  PRODUCT_CHARTER G10/G11 and UPSTREAM_MAPPING carry per-row/paragraph v2
  supersession pointers.

## Verification after Round 1 fixes

- Full Python suite: `1079` tests, `OK (skipped=32)` (after staging all files).
- Go: `go test -count=1 ./...`, `go vet ./...`, `go build ./...`,
  `go test -race -count=1 ./...` pass; coverage api 74.87% (min 70%), auth 87.7%
  (min 80%) via `scripts/check_go_coverage.py`.
- Benchmark schema/contract run exit 0; `publish_result.py --check` valid after
  clean publication.
- Fuzz, secret scan (0 findings), exception check, chaos matrix (7/7), scale
  benchmark all exit 0.

## Caps still open

Docker/Compose/kind, live PostgreSQL/pgvector and multi-worker scale, live
GitHub draft-PR idempotency, GitHub Actions/CI workflows, real-host TLS/backup/
rollback/key-rotation drills, live providers/browser/tool binaries, reference
baselines/XBOW and OIDC/SAML remain unverified or unimplemented as recorded in
`docs/ROADMAP_V2.md`.
