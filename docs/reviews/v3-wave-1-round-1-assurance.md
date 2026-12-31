# V3 Wave 1 — Correctness & Assurance Critic — Round 1

Date: 2026-12-31. Scope: Wave 1 items V3-01 (proof semantics), V3-02 (verification/claims),
V3-07 (audit/frontier) in the working tree on branch `freebuff/production-roadmap`
against base `b0c8565`. Read `git diff b0c8565`, `docs/ROADMAP_V3.md`,
`docs/EXPERTS_V3.md`, `tests/test_proof_semantics.py`, and
`tests/test_audit_frontier.py`. Did not edit code or tests.

## 1. Area ratings

| Area | Rating | Reason |
|---|---:|---|
| Proof semantics and trusted-layer verification | 8/10 | Weak harnesses are capped and `record_proof` rejects overstated payloads; evidence hash coverage is improved. |
| Audit-gap durability and manifest truth | 5/10 | Gap markers work in the covered path, but exit status/schema and total-failure atomicity are not correct. |
| Frontier atomicity and cross-process claims | 7/10 | Capability check and two-process tests are solid; PostgreSQL path is unverified locally and state/event failure is not atomic. |
| Test strength and suite health | 5/10 | New tests are strong in places, but the full suite fails on the manifest schema. |
| Documentation and claim consistency | 6/10 | Verification docs were updated, but several proof docs still describe the old v1 contract/semantics. |

## 2. Findings

### W1-R1-AS-01 — Blocker: run-manifest schema rejects new audit fields; full suite fails
- **Evidence:** `schemas/run-manifest.schema.json:6-33` has `additionalProperties: false`
  and lacks `audit_degraded`, `audit_gap_ids`, `audit_gaps`, and
  `audit_status_error` added at `aegis/runner.py:634-637`.
  Command: `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
  → `Ran 1100 tests ... FAILED (failures=1, skipped=31)`; failing test
  `tests.test_truncation_visibility.ManifestSchemaTests.test_clean_and_truncated_manifests_validate`
  reports all four fields as "additional property ... not in schema".
- **Why it matters:** CI's Python test job fails, and a manifest emitted by `run_scan`
  is not valid under its published schema.
- **Required fix:** Add the four fields to `schemas/run-manifest.schema.json`
  properties (and required list, since the runner always emits them), with faithful
  types. Add or extend a schema test for degraded and clean manifests.
- **Acceptance check:** Full Python suite passes; the clean and audit-degraded
  manifests validate against `schemas/run-manifest.schema.json`.

### W1-R1-AS-02 — High: pre-existing audit gaps do not change exit code in default scans
- **Evidence:** Audit degradation is only added in `aegis/runner.py:598-608`
  (`_write_outputs`), while the exit code is computed earlier at
  `aegis/runner.py:1428-1441`. `_write_outputs` then keeps the original `exit_code`
  in the manifest (`aegis/runner.py:618`) and in `findings.json`/SARIF inputs
  (`aegis/runner.py:656,664`). Reproduced with a pre-existing marker and a
  non-autonomous `run_scan`: `result.exit_code 0`, `manifest.exit_code 0`,
  `audit_degraded True`, `incomplete_reasons ['audit degraded: 1 event(s) failed']`;
  `findings.json` has `incomplete: true` but `exit_code: 0`.
  Existing test `tests/test_audit_frontier.py:177-200` only uses `engine="autonomous"`
  and only asserts `result.exit_code == EXIT_INCOMPLETE`.
- **Why it matters:** A run with a broken audit trail can still exit 0, contradicting
  the fail-closed honesty rule and the manifest/exit-code contract.
- **Required fix:** Compute/append audit degradation before exit-code calculation (or
  recompute exit code and artifact fields when degraded), so `result.exit_code`,
  manifest `exit_code`, findings JSON and SARIF agree. Add a non-autonomous regression
  test with a pre-existing gap that checks all four outputs.
- **Acceptance check:** A degraded run returns `EXIT_INCOMPLETE` with matching
  manifest/findings exit code and `executionSuccessful: false`; a clean run still
  returns the correct pre-existing exit code.

### W1-R1-AS-03 — High: total audit failure leaves committed state with no event and no gap marker
- **Evidence:** State is written before events in `aegis/planner.py:126-166`
  (`GoalStore.create`) and `aegis/frontier.py:296-390` (`add_intent`), with later
  events (`aegis/planner.py:420-423`, `aegis/frontier.py:374-381`). If both the event
  and the gap marker fail, the methods raise `AUDIT_WRITE_FAILED` but the state
  remains. Verified with `_GapWriteFailingStore`:
  `goal persisted True`, `intent persisted True` after `PlannerError`/`FrontierError`.
  `tests/test_audit_frontier.py:157-174` checks the error but never checks that
  state was rolled back or marked.
- **Why it matters:** The caller sees a failure, but an unaudited goal/intent (and
  for `claim`/`complete`, mutated lease/fence state) persists with no event and no
  durable gap marker. This violates the V3-07 acceptance that fault injection cannot
  produce silent or orphaned audit state.
- **Required fix:** Make the state mutation and audit write atomic/compensated, or
  persist a durable gap marker before/when state changes so double failure cannot
  leave an unmarked mutation; otherwise roll back the state change on
  `AUDIT_WRITE_FAILED`. Extend the total-failure test to assert no unaudited persisted
  state (or a durable marker) for goal create and frontier add/claim/complete.
- **Acceptance check:** Fault injection with event and marker writes failing leaves
  no silent persisted state mutation; repeated operations do not see a ghost goal or
  claimed intent without a corresponding audit gap/failure record.

### W1-R1-AS-04 — High: proof documentation still promises the superseded v1 behavior
- **Evidence:** `README.md:267` says harness results are accepted by
  `FindingService.record_proof()` like `proof.lab_demo`; `docs/ARCHITECTURE_V4.md:52-63`
  and `docs/EVALUATION.md:41,260-262` still describe the harnesses as proof plugins
  without the non-impact cap; `docs/SUPPLY_CHAIN.md:98-102` states
  `verify_harness_payload()` requires `contract_version == "aegis-proof-v1"`, while
  `aegis/proof_harnesses.py:49` now requires `aegis-proof-v2`. `docs/THREAT_MODEL.md:78`
  also omits the new non-impact cap.
- **Why it matters:** The change deliberately makes reflection/status harnesses
  non-impact-capable; docs still tell readers the opposite and name a rejected
  contract version. This is a truth/claims defect under AGENTS rule 11 and V3-02.
- **Required fix:** Update README, ARCHITECTURE_V4, EVALUATION, SUPPLY_CHAIN and
  THREAT_MODEL to document `aegis-proof-v2`, the non-impact caps
  (`xss_canary`/`sql_canary`/`reflected_canary` ≤ `REPRODUCED`, `auth_diff` ≤
  `CORROBORATED`), and that only class-specific impact oracles or `proof.lab_demo`
  can reach `IMPACT_DEMONSTRATED`. Keep historical v1 test fixture notes accurate for
  legacy fixtures.
- **Acceptance check:** No current-behavior doc says weak harnesses can feed
  `record_proof()` impact upgrade or requires the v1 contract as current; doc tests
  and proof tests pass.

### W1-R1-AS-05 — Medium: fact and planned-intent audit failures ignore the gap id
- **Evidence:** `aegis/planner.py:420-423` (`FactStore.record`) discards the return
  value of `_event`; `aegis/planner.py:703-706` (`_add_planned_intent`) does the same
  for `frontier.updated`. Goals and frontier intents are marked `audit_degraded` with
  `audit_gap_ids`, but the fact document and the goal for a `frontier.updated` failure
  are not. The engagement-level `audit_gaps` collection still records the gap, so
  this is not fully silent.
- **Why it matters:** Per-document state is inconsistent; a reader of a fact or goal
  sees no degraded marker even though a related event failed, and facts are immutable
  so it cannot be corrected later.
- **Required fix:** Propagate the gap id into the affected document/goal (goal-level
  degraded marker for `frontier.updated`) or document and test explicitly that audit
  degradation is engagement-scoped only. Add assertions for the gap id on the
  affected documents or a clear invariant test.
- **Acceptance check:** Fault-injection tests verify fact and planned-intent event
  failures are discoverable from both the durable gap collection and the affected
  goal/fact state (or an explicit documented scope invariant).

## 3. What was NOT verified

- PostgreSQL `atomic_change`, new `tests/test_pgstore.py:test_atomic_change_and_capability`,
  and live PostgreSQL migrations/CI job behavior (no local PostgreSQL/psycopg server;
  7 skips in the focused PG run, 31 in full suite).
- Go control-plane tests, Docker/Compose/kind, live Playwright/browser, live
  LLM/GitHub/Neo4j adapters and release/security workflows were not run by this
  critic.
- No external target or upstream reference repo was executed (authorized local-only
  scope).
- Backward compatibility of `aegis-proof-v1` payloads was only checked through the
  existing compatibility fixture/tests; no live migration tool was tested.

## 4. Verdict

**CHANGES REQUIRED**

Required before Wave 1 closes: W1-R1-AS-01 (blocker), W1-R1-AS-02, W1-R1-AS-03 and
W1-R1-AS-04 (high), and W1-R1-AS-05 (medium). Optional low notes: PostgreSQL
`atomic_change` takes a collection-wide advisory lock (safe but coarse across
tenants); `verify_harness_payload` allows arbitrary non-impact `impact_result` text.
