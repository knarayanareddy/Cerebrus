# Cerebrus — AEGIS v2 Wave 4 — Security Architecture Critic — Round 1

Date: 2026-12-30
Scope: V2-11, V2-12, V2-13, V2-14, V2-15 (Wave 4 implementation in the working tree;
all files staged). Contract: `docs/ARCHITECTURE_V4.md`.
Reviewer: fresh Security Architecture Critic (did not implement or fix this wave).

## Commands and inspection run

- `git diff --cached --stat` and `git status --short` over the full Wave 4 diff.
- Read `docs/ARCHITECTURE_V4.md`, `docs/ARCHITECTURE_V2.md`, `AGENTS.md`,
  `docs/THREAT_MODEL.md`, `docs/OPERATIONS.md`, `docs/SUPPLY_CHAIN.md`,
  `docs/DRILLS.md`, `docs/BENCHMARKS.md`, `docs/EVALUATION.md`,
  `docs/UPSTREAM_MAPPING.md`, `docs/RELEASE.md`.
- Read security-sensitive code: `aegis/proof_harnesses.py`, `aegis/proof.py`,
  `aegis/findings.py`, `aegis/evidence.py`, `aegis/static_analysis.py`,
  `scripts/retention_job.py`, `scripts/rotate_keys.py`, `scripts/scan_secrets.py`,
  `scripts/check_go_coverage.py`, `benchmarks/publish_result.py`,
  `fuzz/run_fuzz.py`, `controlplane/internal/api/{server,sse,tickets,mfa_handlers,auth_handlers,handlers,graphql}.go`,
  `controlplane/internal/auth/totp.go`, `controlplane/internal/store/*.go`,
  `console/src/sse.ts`, `migrations/0004_identity.sql`, deploy TLS/metrics examples,
  `.github/workflows/{ci,security}.yml`, and the new/updated tests.
- Reproduced proof-plugin mismatch:
  `/opt/homebrew/bin/python3.13 - <<'PY'` called `build_harness_contract(... harness="sql_canary", rule_id="AEGIS-XSS-001")`
  then `verify_harness_payload(...)` → `(True, '')` although
  `proof_plugin("sql_canary").rule_ids == ('AEGIS-SQL-001',)`.
- Reproduced secret-scanner gaps:
  `scripts.scan_secrets.scan_paths` over a temporary directory containing
  `leaked.pem` with a `BEGIN PRIVATE KEY` block returned `([], [])`, and
  `x.txt` containing `password = 'MyRealExamplePassw0rd!'` returned `([], [])`.
- Inspected `controlplane` Go tests and race/coverage configuration; did not edit
  code or tests. The orchestrator reported the full Python suite (`1061 tests OK,
  32 skipped`), Go `test`/`vet`/`build`/`-race`, benchmark, frozen-result check,
  chaos and scale scripts passing locally; this critic did not re-run the full
  suite.

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Proof plugin contracts and trusted proof gating | 5/10 | Contracts and observable hashes exist, but a proof harness plugin is not bound to the finding's rule/class, so a wrong-class harness still passes `record_proof()`. |
| Secret scanning and supply-chain gates | 5/10 | Scanner and policies exist, but key-like file extensions are skipped and broad substring allowlists suppress real-looking secrets. |
| Control-plane identity (SSE tickets, TOTP MFA, metrics) | 7/10 | Ticket single-use/binding, metrics auth and TOTP replay protection are sound; proxy IP rate-limit collapse, unbounded ticket/challenge memory and plaintext TOTP seeds remain. |
| Tenant isolation and data controls | 8/10 | Core REST/SSE/GraphQL/memory/graph cross-tenant tests are present; retention/key-rotation path and symlink checks are solid. |
| Evidence/benchmark publication and fuzz/chaos scripts | 8/10 | No-rewrite publication, checksum checks, bounded fuzz and local-only drills are honest and fail closed in reviewed paths. |
| CI workflow security and deployment docs | 7/10 | Actions are SHA-pinned and top-level permissions read-only; TLS example creates a client-IP/rate-limit issue, and CI/security/image scans remain unverified here. |

## 2. Findings

### SEC4-1 — High — Proof harness plugin is not bound to the finding's rule/class

- **Where:** `aegis/proof_harnesses.py:165-176` (`auth_diff` declares
  `rule_ids=("AEGIS-XSS-001", "AEGIS-SQL-001", "AEGIS-SECRET-001")`;
  `reflected_canary` accepts SECRET), `aegis/proof_harnesses.py:559`
  (`_proof_harness_tool` derives `rule_id` from the stored finding and never
  checks the selected harness/plugin against that rule),
  `aegis/proof_harnesses.py:315-375` (`verify_harness_payload` never checks
  `payload["rule_id"]` against `plugin.rule_ids` or the finding's
  vulnerability class), and `aegis/findings.py:812-852` (trusted
  `record_proof()` only compares `payload["rule_id"]` with `expected_rule`).
- **Evidence (reproduced):**
  ```
  plugin rule_ids: ('AEGIS-SQL-001',)
  payload rule: AEGIS-XSS-001 plugin: sql_canary
  verify: (True, '')
  ```
  `build_harness_contract` accepts `harness="sql_canary"` with
  `rule_id="AEGIS-XSS-001"`, and `verify_harness_payload` returns `(True, '')`.
  The proof tool records the finding's rule id in the evidence, so the trusted
  layer cannot tell that the exploit channel was for a different class.
- **Why it matters:** `IMPACT_DEMONSTRATED` is the strongest proof level and
  AGENTS.md rule 4 says the trusted layer validates that impact evidence matches
  the rule/asset/finding. A prover/verifier pair (or an operator error) can run
  an unrelated harness — for example `sql_canary` against a page for an XSS
  finding, or `auth_diff` against any of the three supported rules — and the
  trusted layer accepts it as impact proof. This weakens the per-class proof
  contract in `docs/ARCHITECTURE_V4.md` and `docs/THREAT_MODEL.md`.
- **Required fix:** Enforce plugin-to-finding compatibility in both the tool and
  the trusted verifier: reject `hashlib`/`rule_id` not in `plugin.rule_ids` and
  check the finding's `vulnerability_class` (or explicit rule-to-plugin map)
  before running the sandbox in `_proof_harness_tool`, and again in
  `verify_harness_payload`/`record_proof()`. Narrow the broad `rule_ids` on
  `auth_diff`/`reflected_canary` to their real classes, and if `auth_diff` is
  meant as an access-control/IDOR plugin add an explicit IDOR rule/class rather
  than mapping it to XSS/SQL/SECRET. Add tests proving a mismatched
  harness/rule combination is rejected and valid combinations still pass.
- **Acceptance check:** A `proof.harness` action whose harness is not allowed for
  the finding's rule/class fails closed with `PROOF_UNAVAILABLE`/`PROOF_EVIDENCE_INVALID`;
  the existing proof/harness/trusted-findings tests pass.

### SEC4-2 — Medium — Secret scanner skips key-like file extensions

- **Where:** `scripts/scan_secrets.py:37-61` (`TEXT_SUFFIXES`) and
  `scripts/scan_secrets.py:199-201` (`if suffix and suffix not in TEXT_SUFFIXES: continue`).
- **Evidence (reproduced):** A temporary directory containing
  `leaked.pem` with `-----BEGIN PRIVATE KEY-----` and no other files returned
  `findings: ([], [])` from `scan_paths(d)`. `.pem`, `.key`, `.p12`, `.jks`,
  `.crt`, `.der` and similar key/certificate suffixes are not in
  `TEXT_SUFFIXES`, so the scanner never reads them even though the
  `private-key` pattern would match their contents.
- **Why it matters:** The documented fail condition is "any finding" for
  committed secrets, and the repository plans to hold evidence/key fixtures and
  operator workflows. A committed PEM/private key with a `.pem` or `.key`
  extension bypasses both the local scan and the CI `secret-scan` job.
- **Required fix:** Include key/certificate/config suffixes (or scan all
  non-binary files by content sniffing rather than an allowlist of extensions),
  while still skipping only explicit generated/binary directories and files.
  Add a regression test with a `.pem`/`.key` private key that must be found.
- **Acceptance check:** `scripts/scan_secrets.py` reports the test `.pem`/`.key`
  private key and exits non-zero, without printing the key value.

### SEC4-3 — Medium — Broad substring allowlist suppresses real secrets in the secret scanner

- **Where:** `scripts/scan_secrets.py:77-110` (`SAFE_VALUE_MARKERS` includes
  `example`, `fixture`, `synthetic`, `dummy`, `sample`, `placeholder`,
  `not-a-real`, `redacted`, `todo`, `xxxx`, `your-`, etc.),
  `scripts/scan_secrets.py:167-169` (`_safe_context` checks marker substrings),
  `scripts/scan_secrets.py:212` (any match containing a marker is skipped).
- **Evidence (reproduced):** `x.txt` containing
  `password = 'MyRealExamplePassw0rd!'` returned `marker findings: ([], [])`.
  A production password/token that happens to contain the word `example`,
  `sample`, `fixture` or `dummy` is silently accepted.
- **Why it matters:** The gate can be bypassed without touching the exception
  registry, and the policy claims only exact synthetic markers are allowed.
  A generic word inside a secret is attacker-controllable in some workflows
  (fixture names, placeholder-like tokens) and is not a safe allowlist.
- **Required fix:** Replace value-substring allowlisting with exact allowed
  values and/or path-scoped exceptions in `security/exception_registry.json`
  (for example allow the specific synthetic test files/values only), or require
  a marker that cannot plausibly appear in a real secret and only apply it to
  known test fixture paths. Add tests showing realistic `example`/`sample`
  password values are still reported.
- **Acceptance check:** A non-fixture file with a generic-secret value containing
  `example`/`sample` is reported; documented synthetic test fixtures still pass
  via exact path/value exceptions.

### SEC4-4 — Medium — Documented TLS reverse proxy collapses rate limiting and audit identity to the proxy IP

- **Where:** `controlplane/internal/api/server.go:490-494` (`clientIP` uses
  `r.RemoteAddr` only), `controlplane/internal/api/auth_handlers.go:91`
  (`key := username|clientIP`) and `controlplane/internal/api/mfa_handlers.go:83`
  (`key := "mfa|" + clientIP`), `deploy/tls/nginx-tls.example.conf:35,47`
  (example proxies `X-Forwarded-For`), and `docs/OPERATIONS.md` TLS section.
- **Evidence:** The Go server never reads `X-Forwarded-For`; behind the provided
  nginx example every request's `RemoteAddr` is the nginx address. Login keys
  become `username|nginx-ip` and all MFA attempts share `mfa|nginx-ip`.
- **Why it matters:** An unauthenticated attacker can send five bad requests for
  a chosen username (or five bad MFA codes) to exhaust the single shared
  rate-limit bucket from the proxy IP, causing denial of service for every user
  behind that proxy during the window. Audit logs also record the proxy IP, not
  the client, for security events. The example is presented as the production
  TLS path.
- **Required fix:** Add an explicit trusted-proxy configuration (only honor
  `X-Forwarded-For` when the direct peer is a configured trusted proxy, take the
  right-most untrusted hop, bound/validate the value), or document a deployment
  where the control plane sees real client addresses, and update the nginx
  example/OPERATIONS guide and tests accordingly. At minimum do not let one
  client's attempts rate-limit unrelated users behind the documented proxy.
- **Acceptance check:** With a configured trusted proxy, per-client IP is used
  for rate limiting and is validated/bounded; tests cover spoofed untrusted
  `X-Forwarded-For` headers and shared-proxy behavior.

### SEC4-5 — Medium — Unbounded in-memory SSE tickets and MFA challenges; login resets limiter before issuing challenges

- **Where:** `controlplane/internal/api/tickets.go:22-50` (map only pruned on
  issue/consume, no per-principal cap), `controlplane/internal/api/mfa_handlers.go:20-55`
  (same for 5-minute challenges), `controlplane/internal/api/auth_handlers.go:106-120`
  (`s.limiter.reset(key)` on password success before issuing a challenge; no
  separate issuance rate limit), `controlplane/internal/api/server.go:121-131`.
- **Evidence:** Any authenticated caller can mint unlimited 30-second stream
  tickets via `POST /api/v1/events/ticket` with no cap. Any caller with a valid
  password for an MFA-enabled user gets a fresh 5-minute challenge on every
  login call; the password limiter is reset before the challenge, and challenges
  are only cleaned when another issue/consume happens.
- **Why it matters:** A compromised viewer token (for tickets) or a password-valid
  session before MFA (for challenges) can allocate unbounded process memory and
  force map scans under the global mutex, causing control-plane denial of
  service. MFA challenge verification is also rate-limited per shared IP key
  (see SEC4-4), not per challenge/user.
- **Required fix:** Cap outstanding stream tickets per principal (and total),
  cap outstanding MFA challenges per user/IP and total, add periodic cleanup
  (or bounded TTL map eviction), and rate-limit ticket/challenge issuance
  independently without resetting the limiter before the second factor is
  verified. Add tests for caps/eviction and repeated issuance.
- **Acceptance check:** Repeated ticket/challenge issuance is bounded and old
  entries expire/evict; a valid password cannot generate unbounded challenges;
  tests cover the limits.

### SEC4-6 — Medium — Local-account TOTP seeds are stored plaintext in PostgreSQL and copied into backups

- **Where:** `migrations/0004_identity.sql:7`
  (`mfa_secret text NOT NULL DEFAULT ''`), `controlplane/internal/store/postgres.go:219,250,285,364`,
  `controlplane/internal/api/mfa_handlers.go:142,194` (`SetUserMFA` with raw
  secret), and `docs/OPERATIONS.md` backup/restore section (dump includes
  `users` including `mfa_*` columns).
- **Evidence:** Enrollment generates a base32 TOTP seed and writes it directly
  to the `users.mfa_secret` column; the backup procedure copies that column
  verbatim. `docs/THREAT_MODEL.md` trusts PostgreSQL as a shared boundary, but
  unlike password/session/token hashes (one-way), the TOTP seed is a directly
  usable second factor.
- **Why it matters:** Read access to the database or to a database backup
  (including off-site copies) lets an attacker mint valid TOTP codes for every
  enrolled user and bypass MFA. The backup/incident-response guide does not
  warn that the backup contains MFA secrets or require extra protection.
- **Required fix:** Encrypt TOTP seeds at rest (for example a versioned
  AEAD/keyed encryption with a key held outside the database, fail-closed when
  the key is absent), or record an explicit accepted risk in the threat model and
  restrict/encrypt backups and document the exposure. Ensure backups/docs list
  the MFA column sensitivity and tests cover encrypted/decrypted seed handling
  without logging the seed.
- **Acceptance check:** Database/backup rows do not expose usable TOTP seeds
  unencrypted (or the residual risk is explicitly documented with mitigations),
  and all MFA login/replay tests still pass.

## 3. Low notes (optional, not blocking by themselves)

- **L-1:** A stream ticket snapshots `Principal` (role/tenant) and only re-checks
  `user.Disabled` on consume; an API token revoked or role changed within the
  30 s TTL still lets its ticket stream until expiry. Consider re-resolving
  current account/role or shortening TTL; document the window.
- **L-2:** An admin can enroll/confirm MFA for another user without a step-up
  authentication for the admin action (`canManageMFA`); admins already hold high
  privilege, but this can lock a user into an admin-controlled factor. Consider
  step-up/audit event.
- **L-3:** `scripts/rotate_keys.py` dry-run only lists labels and does not verify
  that `--key` can actually decrypt any artifact; operator could get a green
  preflight then fail mid-rotation. Dry-run verification would improve assurance.
- **L-4:** `pip-audit==2.7.3` is version-pinned but not hash-pinned in
  `.github/workflows/security.yml:46`, and the Trivy checksum is fetched from the
  same GitHub release over HTTPS. Pin hashes/digests where practical.
- **L-5:** `docs/OPERATIONS.md` incident response uses direct SQL updates for
  revocation/MFA reset with no audit event; add an audit note or API path later.

## 4. What was NOT verified

- **GitHub Actions / CI:** `.github/workflows/{ci,security}.yml` were reviewed
  statically only; no workflow run, `pip-audit`, `govulncheck`, Trivy image scan,
  Docker build or kind/Compose run happened here.
- **Live PostgreSQL/pgvector:** migration `0004_identity.sql`, PostgreSQL MFA
  column updates, backup/restore SQL and live multi-worker scale were not run in
  this VM (no server/`psycopg` here); only the Go memory store and SQLite drills
  were exercised by other agents.
- **Live TLS/nginx, Prometheus scrape, OIDC/SAML:** not present/configured here;
  the TLS example is structural only. OIDC/SAML is documented as not implemented.
- **Live GitHub draft-PR idempotency, live providers, real browser/tool binaries:
  not run; loopback fakes only.
- **Full Python suite / Go tests:** not re-run by this critic; the orchestrator
  reported `1061 tests OK (32 skipped)`, Go `test`/`vet`/`build`/`-race` passing.
- **Proof harness real sandbox execution** and real TLS/network behavior were not
  re-exercised here; findings are based on code inspection plus the two
  reproduced Python snippets above.

## 5. Verdict

**CHANGES REQUIRED**

SEC4-1 is High (trusted proof-class binding bypass). SEC4-2 through SEC4-6 are
Medium and must be fixed or explicitly capped with recorded residual risk before
the wave closes. Low notes are optional.
