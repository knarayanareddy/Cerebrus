# Cerebrus — AEGIS v2 Wave 4 — Security Architecture Critic — Round 2

Date: 2026-12-30
Scope: V2-11..V2-15 at HEAD `800341e` (clean worktree before this review file;
`v2.0.0-rc.1` frozen result published from `3872c3bb`). Contract:
`docs/ARCHITECTURE_V4.md`, `AGENTS.md`.
Reviewer: fresh independent Security Architecture critic (did not implement or
fix Wave 4). Read Round 1 findings and the Round 1 fixes record, re-checked every
Round 1 security finding, looked for regressions in the changed paths, and
re-ran the checks below.

## Verification commands run

- `git status --short` (clean), `git log -3 --oneline` (`800341e`, `3872c3b`,
  `0693437`).
- `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .` →
  `Ran 1079 tests ... OK (skipped=32)`, exit 0.
- `cd controlplane && /opt/homebrew/bin/go test -count=1 ./... && go vet ./... && go test -race -count=1 ./...`
  → all packages pass, exit 0.
- `/opt/homebrew/bin/python3.13 scripts/scan_secrets.py` →
  `{"count": 0, "findings": [], "ok": true, "warnings": []}`, exit 0.
- `/opt/homebrew/bin/python3.13 benchmarks/publish_result.py --check releases/benchmarks/v2.0.0-rc.1/local-lab-smoke-3872c3bb.json`
  → `valid: true`, `dirty: false`, exit 0.
- Reproduced proof-plugin mismatch probe:
  `build_harness_contract(... harness="sql_canary", rule_id="AEGIS-XSS-001")`
  now raises `ToolError("PROOF_UNAVAILABLE")`; the trusted verifier rejects a
  mismatched `rule_id`/plugin with `PROOF_PLUGIN_RULE_MISMATCH`.
- Reproduced secret-scanner probes in a temporary directory: a `.pem` file with
  a private-key block header is reported as `private-key`; a generic-secret
  assignment whose value contains the word `Example` is reported as
  `generic-secret-assignment` (value masked, not printed).
- Read `aegis/proof_harnesses.py`, `aegis/findings.py`, `scripts/scan_secrets.py`,
  `scripts/check_exceptions.py`, `controlplane/internal/api/{server,tickets,mfa_handlers,auth_handlers}.go`,
  `controlplane/internal/api/hardening_test.go`, `controlplane/internal/auth/{totp,mfa_crypto}.go`,
  `migrations/0004_identity.sql`, `docs/OPERATIONS.md`, `deploy/tls/nginx-tls.example.conf`,
  `deploy/.env.example`, `deploy/k8s/01-configmap.yaml`, `deploy/docker-compose.yml`,
  and the Round 1/2 review records.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Proof plugin contracts and trusted proof gating | 9/10 | Harness plugins now declare narrow rule/class bindings; the tool rejects before sandbox execution and the trusted verifier re-checks plugin/rule/class; mismatch tests pass. |
| Secret scanning and supply-chain gates | 9/10 | All regular non-binary files are scanned regardless of extension; PEM headers and realistic generic assignments are found and masked; exceptions are exact-value or registry-scoped, and the registry validates fail-closed. |
| Control-plane identity (SSE tickets, TOTP MFA, metrics) | 9/10 | Tickets/challenges are bounded, cleaned, and separately rate-limited; login limiter is no longer reset before MFA; MFA seeds are AES-256-GCM encrypted at rest with fail-closed missing-key behavior; trusted-proxy client IP handling is bounded and tested. |
| Tenant isolation and data controls | 8/10 | Core cross-tenant tests remain; retention/key-rotation path checks remain in place. No new tenant regression observed in changed paths. |
| Evidence/benchmark publication and fuzz/chaos scripts | 9/10 | Frozen local result is clean-tree, provenance-checked and immutable; publisher refuses dirty/mismatched provenance; no secret values printed. |
| CI workflow security and deployment docs | 8/10 | Workflows are SHA-pinned and read-only by default; TLS example and env examples document the trusted-proxy/MFA-key settings; CI, live PostgreSQL/TLS and image scans remain unverified here. |

## 2. Round 1 findings — re-check

- **SEC4-1 (High) — FIXED.** `ProofPlugin` declarations now narrow
  `rule_ids`/`vulnerability_classes` (`xss_canary`/`reflected_canary` →
  `AEGIS-XSS-001`/`cross_site_scripting`, `sql_canary` →
  `AEGIS-SQL-001`/`sql_injection`, `auth_diff` → `AEGIS-IDOR-001`/access-control
  classes). `_proof_harness_tool` resolves the stored finding's rule and
  vulnerability class and refuses a plugin before sandbox execution with
  `PROOF_UNAVAILABLE`. `build_harness_contract` and `verify_harness_payload`
  reject mismatched rules with `PROOF_UNAVAILABLE`/`PROOF_PLUGIN_RULE_MISMATCH`,
  and `FindingService.record_proof()` re-checks
  `proof_plugin_allows_finding(...)` against the finding rule and class
  (`PROOF_PLUGIN_CLASS_MISMATCH`). Tests cover rule mismatch, class mismatch,
  and `auth_diff` against non-IDOR findings.
- **SEC4-2 (Medium) — FIXED.** `scripts/scan_secrets.py` no longer filters by
  suffix; it walks every regular file (skipping explicit generated/vendor
  directories and NUL-containing binary files) and detects PEM private-key
  block headers on their own line. Reproduced `.pem` probe now returns a
  finding; tests cover `.pem`, `.key`, `.p12`, `.crt`, and extensionless files.
- **SEC4-3 (Medium) — FIXED.** Broad substring markers are gone. Suppression
  requires an exact value in the documented synthetic `SAFE_VALUES` set or a
  scoped entry in `security/exception_registry.json`. A generic-secret
  assignment whose value includes `Example` is now reported (masked), and the
  new test covers that case. The two active registry exceptions (SEC-001/002)
  are path-scoped and expire; invalid/expired entries fail closed.
- **SEC4-4 (Medium) — FIXED.** `clientIP()` ignores `X-Forwarded-For` from
  untrusted peers and, only when `AEGIS_TRUSTED_PROXY_CIDRS` matches the direct
  peer, takes the right-most untrusted hop from a bounded/validated chain
  (header length and hop count limits, malformed values fall back to the peer).
  `parseTrustedProxies` ignores invalid CIDRs. The nginx example, `.env.example`,
  Compose and ConfigMap document `AEGIS_TRUSTED_PROXY_CIDRS`; Go tests cover
  spoofed headers, malformed/oversized headers, and separate per-client buckets
  behind a trusted proxy.
- **SEC4-5 (Medium) — FIXED.** Stream tickets are capped per principal (20) and
  total (500), expired entries are cleaned under lock, issuance is rate-limited
  separately, and randomness failure fails closed. MFA challenges are capped per
  user (5) and total (500), single-use/TTL-cleaned, and issuance has its own
  per-user limiter (`mfaIssueLimiter`). `handleLogin` no longer resets the
  password limiter before MFA verification; the reset happens only in
  `writeSessionLogin` after the second factor succeeds. MFA/challenge verify
  attempts use the rate limiter keyed by `clientIP`. Tests cover caps, expiry
  capacity reuse, limiter-not-reset behavior, and randomness failure.
- **SEC4-6 (Medium) — FIXED.** Enrollment encrypts the TOTP seed with
  `auth.EncryptMFASecret` (AES-256-GCM, random nonce, versioned `enc:v1:` prefix,
  AAD) using the operator-provided 32-byte `AEGIS_MFA_KEY` (base64 or hex,
  parsed at startup; invalid values exit non-zero; absent key makes enroll and
  login fail closed with `MFA_KEY_NOT_CONFIGURED`). Stored values are never
  accepted as plaintext: `DecryptMFASecret` rejects non-`enc:v1:` or wrong-key
  values. `docs/OPERATIONS.md` explicitly documents that `mfa_secret` is
  encrypted, warns that database backups must not be used to recover seeds
  without `AEGIS_MFA_KEY`, and covers key rotation/incident reset. Go tests
  cover wrong-key failure, ciphertext-at-rest, absence of key, and full
  enroll/login/replay/disable flow.

## 3. Findings

No Blocker, High, or Medium findings. The Round 1 security findings are resolved
in code, tests, and docs; no new security regression was found in the changed
paths.

### Non-blocking notes (SEC4R2-1..3, Low)

- **SEC4R2-1 — Low — SSE ticket snapshots role/tenant for up to the 30 s TTL.**
  `streamTicket` stores the principal at issuance and only re-checks the account
  on consume; a token revoked or role changed inside the TTL can still stream
  until ticket expiry. This is the previously noted L-1 window, bounded to a
  short single-use TTL; consider re-resolving current role/token state on
  consume in a later hardening pass. Not blocking.
- **SEC4R2-2 — Low — Scanner synthetic allowlist is a repository-wide exact
  value set.** `SAFE_VALUES` is exact-match (not substring) and the values are
  synthetic fixtures, but a future real secret that exactly equals one of those
  literals would be suppressed. Keep it reviewed in code and prefer
  path-scoped registry entries for any new fixture values. Not blocking.
- **SEC4R2-3 — Low — MFA verify attempt limiter is per client IP, not per
  challenge/user.** Challenges are short-lived, single-use, and capped, and the
  issuance limiter is per user, so the brute-force surface is bounded; a
  distributed-IP attack against a known challenge still relies on the short TTL
  and 6-digit code. Consider a per-user verify limiter later. Not blocking.

## 4. Residual caps (unchanged, not verified here)

- Docker/Compose/kind, live PostgreSQL/pgvector migration `0004_identity.sql`,
  PostgreSQL MFA column updates and live multi-worker scale were not run here.
- GitHub Actions/security workflows, `pip-audit`, `govulncheck`, Trivy image
  scan and SBOM/signing runs were not executed here.
- Live TLS/nginx, Prometheus scrape with a deployed token, OIDC/SAML federation
  (not implemented), live GitHub draft-PR retry, live providers, real browser
  and real external tool binaries were not run here; loopback fakes are not live
  tests.
- MFA seed encryption protects at rest only when `AEGIS_MFA_KEY` is set and kept
  separate from database/evidence backups; the key-custody requirement is
  documented but its live backup/rotation drill is unverified here.

## 5. Verdict

**NO FURTHER REQUIRED CHANGES**

Round 1 security findings SEC4-1..6 are verified fixed with tests and docs; the
remaining notes are low-severity hardening ideas and the recorded environment
caps remain explicit and honest.
