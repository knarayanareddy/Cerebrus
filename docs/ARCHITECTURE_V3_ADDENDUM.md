# AEGIS V3 Addendum — Proof Semantics and Transactional Audit/Frontier (Wave 1)

Date: 2026-12-31. Status: binding addendum for V3 Wave 1 (`docs/ROADMAP_V3.md`
items V3-01 and V3-07). Extends `docs/ARCHITECTURE_V1.md`,
`docs/ARCHITECTURE_V2.md` and `docs/ARCHITECTURE_V4.md`. No change to
`aegis/models.py` and no trust weakening.

## 1. Proof levels and oracle contracts (`V3-01`)

`aegis/proof_harnesses.py` uses proof contract version `aegis-proof-v2`. Every
proof plugin declares `max_proof_level`, `impact_capable` and its
preconditions/control/exploit/cleanup/evidence fields. The contract version,
capability flags and proof-level metadata are included in the observable hash
and fail-closed verification.

Current harness capabilities:

| Plugin/tool | `max_proof_level` | `impact_capable` | Meaning |
|---|---|---|---|
| `proof.lab_demo` (`lab_demo`) | `IMPACT_DEMONSTRATED` | yes (pinned lab only) | Two-action R3 lab proof on the SHA-256-pinned fixture |
| `proof.harness` `xss_canary` | `REPRODUCED` | no | Raw canary reflection only; not browser execution |
| `proof.harness` `reflected_canary` | `REPRODUCED` | no | In-band token reflection; not an OOB callback or execution |
| `proof.harness` `sql_canary` | `REPRODUCED` | no | Injected-vs-control row difference |
| `proof.harness` `auth_diff` | `CORROBORATED` | no | Probe/control status difference; not two-principal ownership impact |
| `proof.harness` `idor_two_account` (V3-06, Wave 2) | `IMPACT_DEMONSTRATED` | yes (pinned loopback lab only) | Two-principal own/cross/equal-privilege/unauthenticated object checks with pinned fixture hash, same-origin URLs and declared `object_id`; trusted layer re-checks pin, loopback origin, paths and digest |
| `proof.harness` `ssrf_callback` (V3-06, Wave 2) | `IMPACT_DEMONSTRATED` | yes (pinned loopback lab only) | Zero-baseline callback ledger, one increment after fetch, negative control leaves count unchanged; trusted layer re-checks pin, loopback origin, paths and digest |
| `proof.harness` `json_body_canary` (V3-06, Wave 2) | `REPRODUCED` | no | JSON body marker reflection only, not execution |

Rules:

- Reflection-only and simple auth/status-difference harnesses never reach
  `IMPACT_DEMONSTRATED`. `FindingService.record_proof()` re-verifies the
  contract/plugin/class and rejects any weak-harness impact claim.
- `IMPACT_DEMONSTRATED` requires a class-specific impact oracle. Wave 1 had
  none for `proof.harness`; Wave 2 adds two bounded loopback oracles
  (`idor_two_account` and `ssrf_callback`) that require the pinned lab fixture
  hash (`PINNED_LAB_SHA256` == `LAB_APP_SHA256`), a loopback origin shared by
  the declared URLs and oracle evidence, correct lab paths/object ids, and the
  existing two-action/two-actor/strong-approval checks. The browser-execution
  impact oracle is **still not implemented** (V3-04 cap). Weak harnesses keep
  `impact_capable=False` and fail closed.
- `aegis-proof-v1` and versionless payloads fail closed with
  `PROOF_CONTRACT_VERSION_INVALID`; they are not silently re-verified under v2.
- Existing two-action, two-actor, independence, cleanup, rule/asset/finding and
  evidence checks are unchanged.

## 2. Store capability and frontier safety (`V3-07`)

- A store advertises transactional guarantees through `capabilities()`. The
  current capability is `STORE_CAP_ATOMIC_CHANGE = "atomic_change"` and means
  `atomic_change(collection, choose)` performs an atomic cross-process
  read-modify-write over a trusted document store. The store API does not itself
  tenant-filter documents: callers such as `Frontier` enforce tenant/engagement
  scope in `choose` (and reject out-of-scope/stale documents).
- `aegis.store.Store` (SQLite) and `aegis.pgstore.PostgresStore` advertise and
  implement `atomic_change`. Custom or in-memory stores must provide the same
  capability to be used for multi-worker frontier claims.
- `Frontier` is fail-closed: if the store does not advertise
  `atomic_change`, construction raises
  `FrontierError("STORE_ATOMIC_CHANGE_REQUIRED")`. The explicit
  `Frontier(..., allow_process_local=True)` option is for single-process
  development/tests only; it must not be enabled for multi-worker or
  multi-replica deployments.
- PostgreSQL `atomic_change` uses a transaction, a collection-scoped advisory
  lock and row locking, and checks any active job fence inside the same
  transaction. PostgreSQL concurrency tests are run in the PostgreSQL CI job
  when a DSN is available; local VM execution without PostgreSQL is recorded as
  unverified.

## 3. Durable audit gaps and run manifest (`V3-07`)

- Planner/frontier event writes use `append_event_with_audit_gap` (or the
  equivalent helper). If the event append fails, a durable marker is written to
  the `audit_gaps` collection with redacted payload/error, source, event type
  and timestamp, and the affected goal/fact/intent is marked `audit_degraded`
  with `audit_gap_ids`/missing event metadata where applicable.
- `audit_gaps` is append-only: normal store update/delete APIs reject deletion
  or modification (SQLite guard and PostgreSQL trigger in
  `migrations/0005_audit_gaps_append_only.sql`). Markers are durable evidence
  and are not deleted to make a later run appear clean.
- If both the event and the durable marker cannot be written, the operation
  fails closed with `AUDIT_WRITE_FAILED`/`AuditWriteError`. Goal transitions emit
  one event per transition and never roll back after any event commits; other
  existing-document rollback uses `atomic_change` compare-and-swap, while failed
  creates use a guarded equality-check delete (with a narrow check-then-delete
  window across processes). If a concurrent writer changed the document,
  rollback refuses with `AUDIT_ROLLBACK_CONFLICT`, preserves the newer state and
  surfaces the conflict rather than overwriting it. The store treats documents
  as a trusted boundary.
- Runner event writes use the same durable audit-gap helper. If a finalize
  event fails, published outputs are rewritten as audit-degraded incomplete
  (with a recorded marker); if the marker also fails, outputs are rewritten as
  FAILED/incomplete with `executionSuccessful: false`, and result, manifest,
  findings JSON, SARIF and run record agree on a non-clean status.
- `audit_status(store, tenant_id=..., engagement_id=...)` returns
  `audit_degraded`, `audit_gap_ids` and `audit_gaps` for a scope. Run manifests
  include `audit_degraded` (boolean), `audit_gap_ids` (string array),
  `audit_gaps` (object array) and `audit_status_error` (string, empty on
  success); the published `schemas/run-manifest.schema.json` declares these
  fields.
- A run with an audit gap is incomplete: the manifest, findings JSON and SARIF
  input carry the degraded/incomplete status and the process exits with
  `EXIT_INCOMPLETE` (6), including non-autonomous scans that observe an earlier
  gap in the same tenant/engagement scope. A clean run keeps its normal exit
  code.
- **Operator reconciliation (current cap):** Wave 1 has no automatic
  acknowledgement/expiry path. A gap permanently marks later runs in that
  scope degraded. Operators must not delete or edit markers; record any manual
  reconciliation in the incident record and preserve the append-only markers
  until a later append-only acknowledgement feature is added. This is a
  documented operational cap, not a claim that the scope is clean.

## 3a. Production-mode crypto and sandbox boundary (Wave 2)

- `AEGIS_REQUIRE_NATIVE_CRYPTO=1` refuses pure-Python signing/AEAD and reports
  `active_backend`/label as `unavailable` when native `cryptography` is absent.
  In this mode only `aegis-aead-v2-native` blobs decrypt; legacy `AEGIS1` and
  `aegis-aead-v2-pure` blobs are refused (`PURE_BACKEND_FORBIDDEN`). No
  migration helper exists yet (AS2-5 cap); re-encrypt stored evidence with the
  native backend before enabling the flag.
- `AEGIS_SANDBOX_MODE=production` forces the `aegis-seccomp-v1` profile and
  forbids insecure fallback; unavailable namespaces or seccomp fail closed.
  Rootless/gVisor, K8s seccomp enforcement and image builds remain unverified.
- `AEGIS_PROXY_CONNECT_MODE=mitm|refuse` controls `CONNECT` handling; the MITM
  path needs native `cryptography` and fails closed without it. Positive TLS
  MITM handshake tests skip when `cryptography` is absent.
- Tool-parser coverage is recorded under the active run id from `ToolContext`
  (resolved by the broker from the action objective); `tool:<name>` remains
  only a non-run fallback.

## 4. Verification references

- Proof semantics/contract tests: `tests/test_proof_semantics.py`,
  `tests/test_proof_harness.py`, `tests/test_proof_plugins.py`,
  `tests/test_proof.py`, `tests/test_findings.py`.
- Audit/frontier tests: `tests/test_audit_frontier.py`,
  `tests/test_planner.py`, `tests/test_frontier.py`, `tests/test_store.py`,
  `tests/test_outbox.py`, `tests/test_pgstore.py` (PostgreSQL cases skip
  cleanly without a DSN and run in CI with PostgreSQL).
- Manifest schema test: `tests/test_truncation_visibility.py` (clean and
  truncated/degraded manifests validate against the published schema).
