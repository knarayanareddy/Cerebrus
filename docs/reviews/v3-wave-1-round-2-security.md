# V3 Wave 1 — Round 2 Security Architecture Review

Date: 2026-12-31
Reviewer: fresh Security Architecture Critic (round 2; did not implement or fix Wave 1)
Scope: current working tree on `freebuff/production-roadmap` against base `b0c8565`
(`git diff b0c8565` plus untracked files), round-1 reviews and
`docs/reviews/v3-wave-1-round-1-fixes.md`.
Items: V3-01 (proof integrity), V3-02 (verification/claims), V3-07 (audit/frontier).

## Area ratings

| Area | Rating | Reason |
|---|---:|---|
| Proof semantics and trusted proof checks (V3-01) | 8/10 | Round-1 downgrade/versioning fixes are present and tested; weak harnesses fail closed and docs match `aegis-proof-v2`. Class-specific impact oracles remain an explicit V3-04/V3-06 cap. |
| Verification and claim honesty (V3-02) | 8/10 | Base-commit CI/Security/live-skip evidence is labeled base-only, current-head CI pending, and the GitHub description update is an explicit manual action. |
| Audit-gap durability and fail-closed exit codes (V3-07) | 5/10 | Append-only markers and schema fields exist, but two new fail-closed defects remain: denied-run manifests violate the schema, and late/concurrent audit degradation can leave exit code 0 while the run is marked incomplete. |
| Frontier capability and rollback safety (V3-07) | 5/10 | Capability check and PG tests are added, but compensation rollback after a committed state mutation is non-atomic, leaves orphan events on partial transition failure, and can overwrite concurrent writers. |
| Documentation accuracy | 6/10 | Stale proof claims are fixed, but the addendum/operator docs overstate store tenant/engagement enforcement and absolute rollback guarantees. |

## Findings

### R2-S1 — High — Denied-run manifests violate the published manifest schema

- **Where:** `aegis/runner.py:907-970` (`_denied`) writes a manifest without
  `audit_degraded`, `audit_gap_ids`, `audit_gaps` and `audit_status_error`;
  `schemas/run-manifest.schema.json:32-35` makes all four required.
- **Evidence:** A denied scan (`run_scan(..., signing_key=None)`) wrote a manifest
  that fails validation with:
  `["$: missing required property 'audit_degraded'", "$: missing required property 'audit_gap_ids'", "$: missing required property 'audit_gaps'", "$: missing required property 'audit_status_error'"]`.
  The round-1 schema fix updated `_write_outputs` only.
- **Why it matters:** The published manifest is a trusted output contract. A
  policy-denied run now emits an invalid manifest, and downstream consumers that
  enforce the schema will reject or mis-handle it.
- **Required fix:** Add the four fields to the `_denied` manifest (false, empty
  arrays, empty string) and add a schema-validation test for a denied/early-exit
  manifest. Check all manifest emission paths validate against the schema.
- **Acceptance check:** Every emitted manifest, including denied and output-failure
  paths, validates with `additionalProperties: false`.

### R2-S2 — High — Partial transition failure rolls back state but leaves a committed audit event; rollback can also overwrite concurrent writers

- **Where:** `aegis/planner.py:232-315` (`GoalStore.transition`), `aegis/planner.py:174-195`
  (`_rollback_goal`), `aegis/frontier.py:236-255` (`_rollback_intent`),
  `aegis/frontier.py:395-410, 480-500, 610-640`.
- **Evidence:** On a goal transition to `FAILED`/`COMPLETED`, the `goal.updated`
  event is appended before the second `goal.failed`/`goal.completed` event. With a
  store where the first event succeeds, the second event fails, and the audit-gap
  marker write fails (`GapFail` + flaky `append_event`), `transition` raises
  `AUDIT_WRITE_FAILED` and restores the goal to `ACTIVE`, but the event table still
  contains `('goal.updated', 'FAILED')`. Reproduced output:
  `raised PlannerError AUDIT_WRITE_FAILED ...; goal status: ACTIVE; events: [('goal.created', None), ('goal.updated', 'FAILED')]; audit gaps: []`.
  The same rollback path uses unconditional `store.put`/`delete` after an
  `atomic_change` commit, so another process can claim/update the intent or goal
  between commit and rollback; the rollback then deletes or overwrites that newer
  state (for example, deleting an intent a second worker already claimed, or
  restoring an old lease over a heartbeat/claim).
- **Why it matters:** V3-07 requires every state transition to be reconstructable
  and multi-worker claims to be safe. A durable event for a rolled-back transition
  is a false audit record. A non-conditional compensating rollback breaks
  cross-process safety under concurrent workers exactly when audit writes fail.
- **Required fix:** Make state + event + gap handling atomic (store-level
  transaction/outbox or persist a durable marker before the state change), or at
  minimum: (1) never roll back a transition after any event has committed;
  (2) make rollback a conditional compare-and-swap that only restores/deletes if
  the current document still matches the exact unaudited mutation (including
  fence/lease/version), otherwise preserve the newer state and surface the audit
  gap; (3) emit a single event per transition or make multi-event emission
  atomic. Add regression tests for partial-event failure and concurrent
  claim/heartbeat during rollback.
- **Acceptance check:** Fault injection never leaves an event that contradicts
  persisted state; a concurrent writer's claim/update cannot be deleted or
  overwritten by an audit-failure rollback; tests prove both cases.

### R2-S3 — High — Late audit degradation detected while writing outputs leaves exit code 0

- **Where:** `aegis/runner.py:1438-1460` computes the exit code from the first
  `audit_status` read and calls `_finalize(..., exit_code)`; `aegis/runner.py:594-647`
  reads `audit_status` again inside `_write_outputs` and sets
  `audit_degraded=True` / adds an incomplete reason, but uses the already-passed
  `exit_code` unchanged for the manifest, findings JSON, SARIF and return value.
- **Evidence:** Patching `audit_status` to return clean on the first read and raise
  on the second read produced:
  `RACE result.exit 0 manifest.exit 0 audit_degraded True incomplete True findings.exit 0 reasons ['audit status unavailable: RuntimeError']`.
  The same mismatch occurs if another worker writes an audit-gap marker in that
  tenant/engagement between the two reads.
- **Why it matters:** A run can be marked degraded/incomplete in every artifact
  while returning success (exit 0) to CI/operators, violating the fail-closed
  contract from round 1.
- **Required fix:** In `_write_outputs`, if the second `audit_status` read reports
  degradation or raises, force `exit_code = EXIT_INCOMPLETE` before building the
  manifest, `findings.json`, `findings.sarif` and the run record, and return that
  same code from `_finalize`/`run_scan` (or perform a single authoritative audit
  read and pass its result through). Add a regression test for a second-read
  failure/concurrent gap and assert all outputs agree.
- **Acceptance check:** Any audit degradation observed before output publication
  yields `result.exit_code == manifest.exit_code == findings.exit_code ==
  EXIT_INCOMPLETE` with `executionSuccessful: false`.

### R2-S4 — Medium — V3 addendum and operator docs overstate store scope and rollback guarantees

- **Where:** `docs/ARCHITECTURE_V3_ADDENDUM.md:45-47` says `atomic_change`
  performs read-modify-write "with tenant/engagement and job-fence enforcement";
  `aegis/store.py:281-324` and `aegis/pgstore.py:423-470` accept no tenant/scope
  argument and write whatever tuple `choose` returns (only `Frontier._atomic_change`
  callers filter scope). `docs/ARCHITECTURE_V3_ADDENDUM.md:74-77` and
  `docs/OPERATIONS.md:269-270` say double audit failure leaves "no unaudited state
  mutation" / "no unaudited ghost state"; R2-S2 shows partial events and failed
  rollback paths violate that absolute statement.
- **Why it matters:** Operators and adapter authors may rely on guarantees the
  store API does not enforce (tenant/engagement scoping) and on an absolute
  rollback guarantee that is actually non-atomic compensation with known race
  windows.
- **Required fix:** Either add explicit tenant/engagement parameters and
  enforcement to the store atomic-change API/tests, or correct the docs to say
  scope is enforced by Frontier callers and the store treats documents as a
  trusted boundary. After fixing R2-S2/R2-S3, qualify the rollback statement to
  the tested fault paths, document compensation/race limits, and ensure schema
  fields are described identically in addendum, operations and README.
- **Acceptance check:** Docs match `Store.atomic_change`/`PostgresStore.atomic_change`
  signatures and behavior; no absolute "no unaudited state" claim remains where a
  rollback or partial-event path can fail; no duplicate contradictory tenant
  enforcement claims.

## What was verified

- `tests.test_audit_frontier`, `tests.test_proof_semantics`, `tests.test_proof_harness`,
  `tests.test_proof_plugins`, `tests.test_proof`, `tests.test_findings`,
  `tests.test_truncation_visibility`, `tests.test_store`, `tests.test_planner`,
  `tests.test_frontier`: **172 tests OK (1 skipped)**.
- Proof-harness current docs/grep: weak harnesses consistently capped at
  `REPRODUCED`/`CORROBORATED`, `aegis-proof-v1` documented as rejected; tool
  description updated; no remaining claim that the four weak harnesses can reach
  `IMPACT_DEMONSTRATED`.
- `schemas/run-manifest.schema.json` now has bounded audit fields and clean/degraded
  manifest tests; `migrations/0005_audit_gaps_append_only.sql` and SQLite triggers
  make `audit_gaps` append-only.
- `tests.test_pgstore` includes new atomic-change/append-only/fence cases, but they
  were locally skipped (no PostgreSQL/psycopg server on this host).

## Not verified

- Full Python suite was not independently rerun by this critic; the fix record
  reports 1103 tests OK with 32 skipped. Focused tests above passed.
- PostgreSQL `atomic_change`, append-only trigger, and new concurrency/fence tests
  were not executed locally; CI PostgreSQL job remains the required check.
- No Go, console, Docker/Compose/kind, Playwright browser, live LLM/GitHub/Neo4j,
  external target, or XBOW/reference-baseline run was performed in this review.
- Current-head CI/Security does not exist yet for the uncommitted working tree;
  base `b0c8565` run `52787951375` evidence remains base-only.
- Low note (not required for closure): `audit_gaps` is append-only but
  `Store.put`/`PostgresStore.put` still allows an arbitrary first insertion shape;
  a malformed marker could make later manifest schema validation fail. Validating
  marker shape or treating malformed markers as `AUDIT_STATUS_INVALID` would harden
  this later.

## Verdict

**CHANGES REQUIRED.** R2-S1, R2-S2 and R2-S3 are High and must be fixed before
Wave 1 can close; R2-S4 must be corrected with those fixes. The round-1 proof and
verification fixes are otherwise sound.
