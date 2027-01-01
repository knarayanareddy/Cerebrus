# V3 Wave 1 — Round 1 Security Architecture Review

Date: 2026-12-31
Reviewer: fresh Security Architecture Critic (did not implement Wave 1)
Scope: working tree on `freebuff/production-roadmap` against base `b0c8565`
(`git diff b0c8565` plus untracked `docs/ROADMAP_V3.md`, `docs/EXPERTS_V3.md`,
`tests/test_proof_semantics.py`, `tests/test_audit_frontier.py`).
Items: V3-01 (proof integrity), V3-02 (verification/claims), V3-07 (audit/frontier).

## Area ratings

| Area | Rating | Reason |
|---|---:|---|
| Proof semantics and trusted proof checks | 7/10 | Weak reflection/status harnesses are now explicitly non-impact and rejected by `record_proof`; contract metadata and hashing tightened. Docs still describe the old proof-harness capability. |
| Verification and claims (V3-02) | 8/10 | Core docs now record CI/live-adapter evidence and local caps; stale proof-contract claims remain in README/EVALUATION/ARCHITECTURE_V4/SUPPLY_CHAIN. |
| Audit gaps and frontier safety | 6/10 | Silent event failures are replaced with durable audit-gap markers and multi-worker stores fail closed; manifest schema was not updated (full suite fails) and markers are mutable documents. |
| Fail-closed behavior and tests | 7/10 | New proof and audit tests are meaningful and targeted; full Python suite has 1 failure in the published manifest contract test. |

## Findings

### S1 — Blocker — Run manifest schema rejects the new audit fields (full suite fails)
- **Where:** `aegis/runner.py:634-637` emits `audit_degraded`, `audit_gap_ids`,
  `audit_gaps`, and `audit_status_error`; `schemas/run-manifest.schema.json:6-33`
  has `"additionalProperties": false` and does not declare those properties.
- **Evidence:** `/opt/homebrew/bin/python3.13 -m unittest discover -s tests -t .`
  ran 1100 tests with 1 failure (31 skipped):
  `tests.test_truncation_visibility.ManifestSchemaTests.test_clean_and_truncated_manifests_validate`
  failed at `tests/test_truncation_visibility.py:438` with:
  `additional property 'audit_degraded' not in schema`, plus `audit_gap_ids`,
  `audit_gaps`, `audit_status_error`.
- **Why it matters:** The published run-manifest schema is a trusted output contract;
  every scan now emits fields consumers and the schema reject. CI will fail and
  V3-07 cannot be accepted while manifests are invalid.
- **Required fix:** Add the four fields to `schemas/run-manifest.schema.json`
  (required or explicitly optional, with bounded types/shape) and add a schema test
  for a degraded manifest generated after an event-write failure. Keep
  `additionalProperties: false`.
- **Acceptance check:** Full Python suite passes with 0 failures; clean and degraded
  manifests validate against the published schema.

### S2 — Medium — Proof-harness documentation still claims compatibility that was removed
- **Where:** `README.md:267` says proof-harness results are accepted by
  `FindingService.record_proof()` through the same checks; after this wave
  `aegis/findings.py:855-858` rejects every current weak harness plugin because
  `impact_capable` is false and `max_proof_level` is not `IMPACT_DEMONSTRATED`.
  `docs/EVALUATION.md:41` still calls them auth-diff/IDOR and canary SQL/XSS proof
  harnesses; `docs/ARCHITECTURE_V4.md:53-62` describes the old contract behavior;
  `docs/SUPPLY_CHAIN.md:99-100` still says `verify_harness_payload()` requires
  `contract_version == "aegis-proof-v1"` while the code now uses
  `aegis-proof-v2` (`aegis/proof_harnesses.py:57`). The registered tool description
  at `aegis/proof_harnesses.py:792` also still calls them proof harnesses.
- **Why it matters:** Operators and downstream reviewers may believe reflection or
  status differences can still be submitted as accepted proof evidence, or that
  legacy `aegis-proof-v1` evidence remains accepted. False proof-capability claims
  contradict the trust model and AGENTS rule 11.
- **Required fix:** Update the owned docs and tool description to say these four
  harnesses are reproduction/corroboration evidence only (`REPRODUCED`/`CORROBORATED`,
  never `IMPACT_DEMONSTRATED`), note the `aegis-proof-v2` version bump and fail-closed
  rejection of old payloads, and remove the claim that `record_proof()` accepts them.
- **Acceptance check:** Grep of README/docs/tool descriptions has no claim that the
  four weak harnesses can reach `IMPACT_DEMONSTRATED` or that `aegis-proof-v1` is
  accepted; docs state the actual max proof levels and version.

### S3 — Medium — Audit-gap markers are mutable and deletable through normal store APIs
- **Where:** `aegis/store.py:28` defines append-only protection only for `decisions`;
  `aegis/store.py:256-263` and `aegis/pgstore.py:403-413` allow `delete()` on any
  other collection, including `audit_gaps`; `migrations/0001_init.sql:157` only
  protects `decisions`. `aegis/store.py:117-125` (`audit_status`) only checks whether
  marker documents exist.
- **Why it matters:** The new guarantee in V3-07 is that failed audit events leave a
  durable, visible marker. A bug or caller with store access can delete or overwrite
  `audit_gaps` documents and make later manifests report clean audit status, hiding
  the gap. This weakens the auditability guarantee the change is meant to create.
- **Required fix:** Make `audit_gaps` append-only (extend `_APPEND_ONLY_COLLECTIONS`
  and add SQLite/PostgreSQL delete/update guards/triggers), or persist gap markers
  in the append-only events/outbox path. Add tests that direct delete/update is
  rejected and that `audit_status` still reports the gap.
- **Acceptance check:** Both SQLite and PostgreSQL reject deletion/update of an
  audit-gap marker; fault-injection tests still show the gap visible.

### S4 — Medium — PostgreSQL `atomic_change` has only a single-thread counter test; concurrency and fence behavior are not proven
- **Where:** `tests/test_pgstore.py:63-78` tests one connection incrementing a counter
  and an exception rollback. It does not test competing processes/connections,
  `Frontier.claim()` across connections, lease-loss stale-owner rejection, or an
  active `fenced_job` token. The implementation is in
  `aegis/pgstore.py:415-465`.
- **Evidence:** New `tests.test_pgstore` cases are skipped locally because no
  PostgreSQL server/DSN is available; only SQLite two-process tests in
  `tests/test_audit_frontier.py:227-292` executed here.
- **Why it matters:** V3-07 requires cross-process claims every store adapter must
  pass. PostgreSQL is the production adapter; an advisory-lock/`FOR UPDATE` SQL
  mistake would not be caught by the current test and could allow duplicate or stale
  claims.
- **Required fix:** Add PostgreSQL concurrency tests using two connections/processes
  for `Frontier.claim()` exactly-once, stale-owner completion rejection, and active
  job-fence enforcement; run them in the PostgreSQL CI job (`tests/test_pgstore.py`
  already skips only when DSN is absent).
- **Acceptance check:** PostgreSQL CI job passes the new concurrency/fence tests;
  local skip is recorded honestly.

### S5 — Low — A single audit gap permanently marks all later runs in the engagement incomplete
- **Where:** `aegis/store.py:117-125` returns every gap for the tenant/engagement;
  `aegis/runner.py:600-608` sets `audit_degraded=True` and appends an
  `incomplete_reasons` entry for any such gap. There is no acknowledgement or
  reconciliation path, and `audit_gaps` are not run-scoped.
- **Why it matters:** A transient event-write failure leaves the engagement unable
  to produce a clean run indefinitely unless someone deletes markers (which S3
  currently allows). This is fail-closed, but it is an operational trap and
  encourages unsafe deletion.
- **Required fix:** Either scope the runner's audit-gap check to the current run /
  explicit gap records, or add an append-only operator reconciliation event that
  records acknowledgement without deleting the gap. Document the operator workflow.
- **Acceptance check:** A later clean run after a resolved transient failure is
  either clean with a recorded reconciliation event, or the permanent-degradation
  behavior is explicitly documented and tested.

## Not verified

- PostgreSQL `atomic_change` and new PG tests were not executed locally (no
  PostgreSQL/psycopg DSN); only SQLite tests ran.
- No live or Docker/kind/Linux sandbox/Playwright browser tests were run in this
  review.
- GitHub Actions run logs cited in docs (`52787951375`, `52950928832`, etc.) were not
  independently re-fetched or re-run by this critic.
- No upstream reference repositories, XBOW track, or external network targets were
  run.
- The roadmap/expert docs were reviewed for consistency only; no acceptance claim
  for V3-02/V3-07 is treated as closed while S1 and S4 remain.

## Verdict

**CHANGES REQUIRED.** Fix S1 before merge; S2 and S3 should be fixed in the same
wave or explicitly recorded as capped findings. S4 needs a PostgreSQL concurrency
check before the multi-worker guarantee is called proven.
