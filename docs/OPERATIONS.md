# Cerebrus — AEGIS operations guide (Wave 4)

Date: 2026-12-30. Scope: V2-13 production identity, data controls and
multi-tenant isolation. Extends `docs/RELEASE.md` (release, upgrade, rollback,
backup/restore) and `deploy/README.md` (deployment).

**Verification status in this VM:** Go control-plane tests (`go test ./...`,
`go vet ./...`, `go build ./...`) and targeted Python tests pass locally
(`tests.test_retention_job`, `tests.test_tenancy_v2`,
`tests.test_release_artifacts` fake-control-plane checks). **Not run here:**
live PostgreSQL/pgvector migrations (`0004_identity.sql`), Docker/Compose/kind,
live OIDC/SAML providers, Prometheus scraping with a deployed token, TLS
termination on a real ingress, and backup/restore or key-rotation drills on a
real host. Those stay unverified until CI or an operator runs them.

## 1. Identity and session controls

- **Local accounts:** scrypt password hashes, 12-hour sessions, scoped API
  tokens, RBAC on every `/api/v1` route. Login is rate limited per username and
  client IP.
- **TOTP MFA (local accounts):** RFC 6238 SHA-1, 6 digits, 30-second step,
  +/- one-step window, replay-protected via the last accepted step
  (`migrations/0004_identity.sql`).
  - **Seeds are encrypted at rest.** Set `AEGIS_MFA_KEY` to a 32-byte key
    (base64 or 64 hex characters, for example `openssl rand -base64 32`). The
    database/backups store only an AES-256-GCM envelope (`enc:v1:...`). When the
    key is missing or wrong, enrollment and MFA verification fail closed
    (`MFA_KEY_NOT_CONFIGURED`); there is no plaintext fallback. Back up
    `AEGIS_MFA_KEY` separately from the database and evidence backups; if it is
    lost, reset affected users' MFA in the database and re-enroll them.
  - Enroll: `POST /api/v1/users/{id}/mfa/enroll` (self or admin). The secret and
    `otpauth://` URI are returned once and never logged.
  - Confirm: `POST /api/v1/users/{id}/mfa/confirm` with `{"code": "123456"}`.
  - Login with MFA enabled returns `202 {"mfa_required": true, "challenge": ...,
    "expires_at": ...}` and **no session token**. Complete it with
    `POST /api/v1/auth/mfa` and `{"challenge": ..., "code": ...}`. The challenge
    is short-lived, single-use, rate limited and stored in process memory. The
    password limiter is not reset until MFA succeeds, and challenge issuance
    is rate limited per user. Outstanding challenges are capped (5 per user,
    500 total by default); attempts to exceed the cap return `429`.
  - Disable: `DELETE /api/v1/users/{id}/mfa` with a fresh `code`.
  - **Rotation:** to rotate `AEGIS_MFA_KEY`, re-enroll enrolled users (reset
    `mfa_enabled=false`, `mfa_secret=''`, `mfa_last_step=0` in the database and
    enroll them again with the new key); old envelopes cannot be migrated
    without the old key, so keep the old key only as long as needed to verify
    nothing else uses it.
- **SSE stream tickets:** browser EventSource cannot send an Authorization
  header, so the console calls `POST /api/v1/events/ticket` with its bearer token
  and opens `/api/v1/events/stream?ticket=...`. Tickets are single-use,
  short-lived (30 s by default), bound to user/role/tenant/engagement and
  consumed atomically. `?token=` in a URL is rejected with
  `401 TOKEN_IN_QUERY_FORBIDDEN`. Non-browser clients may still send a bearer
  header directly.
  - **Bounds:** outstanding tickets are capped per principal (20 by default)
    and in total (500), issuance is rate limited per user, and expired tickets
    are pruned on issue/consume. Secret generation fails closed on RNG failure.
  - **Cap:** stream tickets and MFA challenges live in control-plane process
    memory. A multi-replica control plane needs sticky stream routing or a
    shared ticket store; this is a single-replica deployment assumption until a
    later change.
- **Metrics:** `/metrics` is no longer anonymous. Scrape with an admin bearer
  token or with `AEGIS_METRICS_TOKEN` configured on the control plane and sent as
  `Authorization: Bearer <token>` (see `deploy/observability/prometheus-scrape.example.yaml`).
  Use a dedicated scrape token, store it in a Secret, and keep network access
  restricted.
- **OIDC/SAML:** **not implemented** in this wave. External IdP federation, SAML
  assertions and IdP-initiated logout are an explicit cap; do not present the
  control plane as SSO-ready. Use scoped API tokens and local accounts with MFA
  in the meantime.

## 2. TLS and ingress

- Do not run the control plane on an untrusted network without TLS. Set
  `AEGIS_INSECURE_HTTP=1` only for loopback evaluation or behind a trusted
  TLS-terminating proxy on a private network.
- `deploy/tls/README.md` and `deploy/tls/nginx-tls.example.conf` show a minimal
  nginx reverse proxy that terminates TLS, keeps SSE buffering off, forwards
  `/api/` and `/`, and sets HSTS. Replace all placeholder hosts/certificate paths.
- **Trusted proxy:** when deployed behind nginx/ingress, set
  `AEGIS_TRUSTED_PROXY_CIDRS` to the proxy source address/CIDR as seen by the
  control plane (for example `10.0.0.0/8`). Only then is `X-Forwarded-For`
  honored, using the right-most untrusted hop with a 2048-byte/16-hop bound and
  IP validation. Spoofed headers from untrusted peers are ignored. Without this
  setting, every client behind the proxy shares one login/MFA rate-limit bucket
  and audit key.
- The example is structural and was **not tested against a live nginx or TLS
  certificate in this VM**.

## 3. Backup and restore

Run these before every upgrade, key rotation, retention deletion or major
remediation. Record date, operator, size and restore time for each drill.

### Backup

1. Stop the worker (and optionally the control plane) or use a consistent
   database snapshot.
2. PostgreSQL:
   ```bash
   pg_dump --format=custom --no-owner --dbname "$AEGIS_DATABASE_URL" \
     --file /secure/backups/aegis-$(date -u +%Y%m%dT%H%M%SZ).dump
   ```
   The dump must include `documents`, `events`, `outbox`, `jobs`,
   `job_side_effects`, `outbox_deliveries`, `users` (including `mfa_*` columns;
   `mfa_secret` is encrypted with `AEGIS_MFA_KEY`), `sessions`, `api_tokens`,
   `memories`, and `schema_migrations`.
3. Evidence store: snapshot or copy the evidence directory (for example
   `/data/runs` or the configured evidence root) while writes are stopped, or
   take a filesystem snapshot.
4. Operator signing key: back up the key file out-of-band with mode `0600`,
   separate from the database and evidence backup. Without it, RoE, approvals,
   evidence encryption and bundles cannot be verified or decrypted.
5. Back up `AEGIS_MFA_KEY`, `AEGIS_METRICS_TOKEN` and release signing keys in
   separate secret storage. The database backup alone cannot recover usable MFA
   seeds without `AEGIS_MFA_KEY`. Never copy secrets into reports or this
   repository.

### Restore

1. Provision a clean PostgreSQL 16 + pgvector instance.
2. `pg_restore --no-owner --dbname "$AEGIS_DATABASE_URL" /secure/backups/<dump>`.
3. Restore the evidence/runs directory with the original ownership (uid `10001`
   in containers, or the host worker user).
4. Restore the operator key with mode `0600` on the worker host only.
5. Start the stack and verify:
   - `/healthz` and `/readyz` return OK;
   - login works (and MFA still challenges an enrolled user);
   - a prior run manifest and evidence bundle verify (`aegis evidence verify`
     with the operator key);
   - a prior finding and its history render in the console/API;
   - `aegis_queue_depth` returns to baseline and outbox lag is near zero.
6. Record the drill result in `docs/RELEASE.md` section 5. Local SQLite chaos
   and backup/restore round-trip evidence is in `docs/DRILLS.md`; live
   PostgreSQL/volume restore remains unverified here.

## 4. Incident response and revocation

1. **Contain:** stop the worker to stop new actions; keep the control plane up
   for evidence review if it is safe to do so. Do not delete logs or evidence.
2. **Revoke API tokens:** `DELETE /api/v1/tokens/{id}` for every affected token,
   or revoke by SQL if the API is unreachable:
   ```sql
   UPDATE api_tokens SET revoked_at = now() WHERE revoked_at IS NULL;
   ```
3. **Revoke sessions:** logout revokes the current session. To revoke all
   sessions immediately, run:
   ```sql
   UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL;
   ```
   then investigate. Sessions also expire after 12 hours.
4. **Reset MFA:** if a factor is lost or suspected compromised, an admin resets
   it directly in the database (no secret is printed) and requires re-enrollment:
   ```sql
   UPDATE users SET mfa_enabled = false, mfa_secret = '', mfa_last_step = 0
   WHERE user_id = '<user_id>';
   ```
5. **Rotate the operator key** (section 5) and re-issue RoE/approvals if the key
   is suspected compromised. Old signed evidence must be verified with the old
   public key or previous key material; keep old verification keys archived.
6. **Rotate `AEGIS_MFA_KEY`** if it is exposed: reset MFA for enrolled users and
   have them re-enroll under the new key (see section 1). Rotate
   `AEGIS_METRICS_TOKEN` and any release signing key. Remove leaked tokens from
   CI secrets and re-run affected jobs.
7. **Review:** pull the append-only `events` collection, policy decisions, job
   side-effect records and evidence audit for the incident window. Record the
   timeline, scope and follow-up items. Do not alter historical findings or
   evidence; write a new record.

## 5. Key rotation

### Evidence encryption key

Use the operator wrapper (dry-run by default, keys never printed, key files must
be mode `0600`):

```bash
# Plan only (no changes)
python3 scripts/rotate_keys.py --dir /data/evidence \
  --key old-operator.key --new-key new-operator.key

# Apply, optionally updating persisted SQLite evidence records
python3 scripts/rotate_keys.py --dir /data/evidence \
  --key old-operator.key --new-key new-operator.key \
  --store /data/run/aegis.db --apply
```

`--previous-key` is repeatable for older keys during migration. The script
wraps `EvidenceStore.rekey`, rewrites encrypted blobs and metadata, and updates
persisted `evidence` records when `--store` is given. Rotate per artifact is
not a database transaction; back up first. After rotation, configure the store
with the new key and old keys as `previous_cipher_keys` until all old bundles
are retired. Verify old bundles before deleting old key material.

### Release signing key

Follow `docs/RELEASE.md`: publish the new public key out-of-band, keep old
public keys for verifying old manifests, and re-sign only new releases. Never
commit private keys or print them in CI logs.

## 6. Retention and deletion

Retention defaults by data class: `raw` 30 days, `redacted` 90 days, `meta`
365 days. A signed approved RoE may override `raw` with
`raw_evidence_retention_days` (1–3650); the override is verified with
`--roe` + `--key`.

```bash
# Dry-run plan (default): prints expired candidates and byte counts as JSON
python3 scripts/retention_job.py --root /data/evidence \
  [--engagement-id eng_x] [--tenant-id t1] \
  [--roe signed-roe.json --key operator.key]

# Delete only after reviewing the plan; both flags are required
python3 scripts/retention_job.py --root /data/evidence --apply --yes
```

Safety properties:
- shared content-addressed blobs stay until the **newest** referencing artifact
  has expired;
- symlinks, invalid paths, traversal and paths outside the evidence root are
  refused;
- **fail closed per engagement:** if any metadata entry in an in-scope
  engagement is corrupt, unreadable, symlinked or mismatched, the plan emits no
  raw/redacted/meta deletion candidates for that engagement, reports it in
  `blocked_engagements` and `skipped` (with reason codes), and `--apply --yes`
  exits `2` with `RETENTION_PLAN_BLOCKED` until the metadata is repaired;
- metadata files expire only after the `meta` class window;
- deletion is permanent: back up first and keep the plan output for audit;
- there is no built-in scheduler; run the script from an operator-controlled
  cron/systemd timer with logging.

`aegis evidence retention` is not a CLI subcommand in this wave; the script is
the supported operator entry point.

## 7. Multi-tenant isolation status

- Go control-plane REST, SSE, job and GraphQL queries filter by exact tenant
  (`controlplane/internal/api/handlers.go`, `graphql.go`, `sse.go`); tenant
  tokens are admin-only to mint and can only reduce a role.
- Cross-tenant tests now cover REST lists/gets, jobs, events, SSE ticket
  binding/streaming, GraphQL queries and tenant-token minting
  (`controlplane/internal/api/identity_test.go`).
- Python memory, graph, anchor and retention lookups are tenant-filtered and
  covered by `tests/test_tenancy_v2.py`.
- **Cap:** the shipped deployment is still single-tenant per control plane.
  Multi-customer hosting on one shared database with one control plane needs a
  separate review, per-tenant key management and rate-limit isolation. Do not
  present a shared deployment as multi-tenant production isolation.

## 8. Production drills (unverified here)

The procedures above are written for operators. No backup/restore drill, token
revocation drill, MFA reset drill, key rotation drill or TLS termination test
was executed against a real PostgreSQL/nginx/container stack in this VM. Run
and record each drill before a production claim. Local SQLite-only chaos and
backup/restore evidence is recorded in `docs/DRILLS.md` and is not a substitute
for the live stack drills.

## 9. V3 audit gaps, manifests and store capability

See `docs/ARCHITECTURE_V3_ADDENDUM.md` for the binding V3 Wave 1 contract.

- **Audit gaps are durable and append-only.** If a planner/frontier event cannot
  be written, the engine writes a redacted marker to the `audit_gaps` collection
  and marks affected goals, facts and intents `audit_degraded` with
  `audit_gap_ids`/missing-event metadata where applicable. Normal store
  update/delete calls, SQLite guards and PostgreSQL triggers
  (`migrations/0005_audit_gaps_append_only.sql`) reject modifying or deleting
  markers. If both the event and the marker fail, the operation fails closed
  with `AUDIT_WRITE_FAILED`. Goal transitions never roll back after an event
  commits; other rollback is conditional compare-and-swap (guarded delete for
  failed creates) and refuses with `AUDIT_ROLLBACK_CONFLICT` if a newer writer
  changed the document. If a finalize event fails, runner outputs are rewritten
  as audit-degraded incomplete or FAILED/incomplete so nothing stays falsely
  clean on disk.
- **Run manifests and exit status.** `run-manifest.json` now includes
  `audit_degraded` (boolean), `audit_gap_ids` (string array), `audit_gaps`
  (object array) and `audit_status_error` (string). A run in a scope with an
  existing audit gap is incomplete: the manifest, findings JSON and SARIF input
  carry degraded/incomplete status and the process exits with `EXIT_INCOMPLETE`
  (6), including non-autonomous scans. A clean run keeps its normal exit code.
- **Store capability.** `Frontier` requires the store to advertise
  `capabilities()` containing `atomic_change` (transactional, cross-process
  read-modify-write over a trusted store; `Frontier` callers enforce
  tenant/engagement scope, and the PostgreSQL implementation checks an active
  job fence in the same transaction). If the
  capability is missing, construction fails closed with
  `FrontierError("STORE_ATOMIC_CHANGE_REQUIRED")`. `allow_process_local=True` is
  an explicit single-process development/test opt-in only; do not enable it for
  multi-worker or multi-replica deployments. SQLite `Store` and PostgreSQL
  `PostgresStore` advertise the capability; PostgreSQL concurrency tests run in
  the PostgreSQL CI job and remain unverified on a host without PostgreSQL.
- **Reconciliation cap (no automatic clean-up).** Wave 1 has no automatic
  acknowledgement or expiry path; one gap permanently marks later runs in that
  tenant/engagement scope degraded. Operators must not delete or edit markers.
  Record manual reconciliation in the incident record and preserve the
  append-only markers until an append-only acknowledgement feature is added.
  This permanent-degradation behavior is a documented cap, not a clean scope
  claim.

## V3 Wave 2 production-mode settings (unverified in the local VM)

These settings were added by the partial V3 Wave 2 runtime slice. The worker,
proxy and browser images were **not built or run in this VM**; the positive
native-crypto and TLS MITM paths were **not run** because `cryptography` is not
installed here. Treat all of them as unverified until CI builds the images.

- `AEGIS_REQUIRE_NATIVE_CRYPTO=1` (worker image only): signing and AEAD refuse
  the pure-Python backend and fail closed when native `cryptography` is absent
  (`PURE_BACKEND_FORBIDDEN` / `MITM_CRYPTO_UNAVAILABLE`). The default CLI scan
  does not set this variable and keeps the lazy pure-Python fallback.
- `AEGIS_SANDBOX_MODE=production` (worker image only): the sandbox forces the
  `aegis-seccomp-v1` profile and forbids `allow_insecure`/`rlimit-only`
  fallback; it fails closed when namespaces or seccomp install are unavailable.
  `development` keeps the previous explicit opt-in behavior.
- `AEGIS_PROXY_CONNECT_MODE=mitm|refuse` (proxy; default `mitm`): `mitm`
  terminates `CONNECT` with an ephemeral CA and fails closed when
  `cryptography` is absent; `refuse` restores `PROXY_CONNECT_UNSUPPORTED`.
- `AEGIS_PROXY_CA_PEM_PATH` (proxy): where the public ephemeral CA PEM is
  written. Import that PEM into the browser/operator trust store before using
  `CONNECT` interception; remove it when the proxy stops. Never import the CA
  private key (it stays in memory only).
- **Encryption-at-rest compatibility (AS2-5 cap):** in production mode only
  `aegis-aead-v2-native` blobs decrypt. Legacy `AEGIS1` and
  `aegis-aead-v2-pure` blobs are refused with `PURE_BACKEND_FORBIDDEN`; no
  migration helper exists yet. Re-encrypt or rekey stored evidence with the
  native backend before enabling `AEGIS_REQUIRE_NATIVE_CRYPTO=1` on an
  existing deployment.
- **Semgrep provenance (PR2-3 cap):** the default `semgrep.scan` argv uses the
  registry config `p/security-audit`, which is an unpinned external input. The
  local file `deploy/docker/tools/semgrep-rules/taint-rules.yml` is an
  unexecuted draft rule pack and is not wired to any runtime argv or digest.
- **Tool and browser caps:** Nuclei/sqlmap/Semgrep/nmap wrappers and fail-closed
  parsers exist, but real tool binaries and tool container images are metadata
  only in this VM and were not run/built; the tool container manifests are not
  wired as a default Compose path. `browser.session` needs an external
  `BROWSER_DRIVER` (draft browser container unbuilt/unverified), and the proxy
  `CONNECT` TLS MITM path is unverified against real certificates locally.
