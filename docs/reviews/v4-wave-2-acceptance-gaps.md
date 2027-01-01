# V4 Wave 2 Acceptance Gap Record

**Date:** 2027-01-01
**Scope:** V4-04 and V4-05 (Wave 2). This record inventories remaining acceptance
work and concrete gaps before the Wave 2 cap can close. It is not a waiver and
does not close V4-04 or Wave 2.

## Evidence already met

- **Versioned migration discovery (V4-04 item 1, partial):**
  `aegis/pgstore.py` discovers sorted versioned `migrations/*.sql` files that
  record a `schema_migrations` row (`0001`..`0004`), failing closed on a missing
  directory or unknown unversioned numeric migration. After the versioned loop,
  it applies the explicit idempotent `0005_audit_gaps_append_only.sql` guard.
  Discovery tests are in `tests/test_pgstore.py::MigrationDiscoveryTests`.
- **Fresh-database coverage (V4-04 item 2, G1 closed 2027-01-01):**
  `tests/test_pgstore.py::test_fresh_schema_applies_versioned_migrations_and_audit_guard`
  creates a fresh database, constructs `PostgresStore`, and checks versions
  `0001`..`0004`, all `0003` tables (`planner_goals`, `planner_intents`,
  `planner_facts`, `planner_evidence_links`, `asset_anchors`,
  `embedding_versions`, `proxy_receipts`, `browser_events`), `users`, the MFA
  columns `mfa_enabled`, `mfa_secret` and `mfa_last_step`, and the
  `audit_gaps_immutable` trigger on `documents`. It then discards `_ENSURED`,
  constructs a second `PostgresStore` on the same fresh database, and rechecks
  the versions, tables, MFA columns and trigger. CI run `53207588696` on head
  `bfb17f02` passed the PostgreSQL job `164768781223`: `Ran 101 tests in
  2.138s`, `OK`.
- **CI matrix (V4-04 item 3, partial):** CI run `53204128134` passed all 12
  `ci.yml` jobs on code head `3cf0b041` (tree `cbe1b8d4`), including PostgreSQL
  (`101 tests`, `OK`), Compose, Kind, images and Playwright. Local VM tests skip
  PostgreSQL/Podman/runsc/Docker/K8s and remain explicitly unverified locally.
- **Fix record:** Round-5 fixes and evidence are in
  `docs/reviews/v4-wave-1-round-5-fixes.md`. Remote branch head at the time of
  this update is `bfb17f02` (test change `97fffaf7`; temporary test workflow
  removed in `bfb17f02`).

## Concrete gaps before V4-04 can close

### G1 — Closed (2027-01-01): Fresh-schema idempotent rerun and full object checks

Closed by extending `test_fresh_schema_applies_versioned_migrations_and_audit_guard`
in `tests/test_pgstore.py`. The test now asserts all `0003` tables,
`users.mfa_last_step`, exact sorted `schema_migrations` versions, and the audit
trigger; it then discards `_ENSURED`, constructs a second `PostgresStore` on
the same fresh database, and repeats the version, table, MFA column and trigger
checks.

**Evidence:** local `python3 -m unittest tests.test_pgstore -v` ran 3 tests,
`OK (skipped=7)` because this VM has no PostgreSQL server. CI run `53207588696`
on head `bfb17f02` passed PostgreSQL job `164768781223` (`Ran 101 tests in
2.138s`, `OK`). Test change is in commit `97fffaf7`. No further G1 work remains.

### G2 — CI success artifacts are not published

`.github/workflows/ci.yml` uploads only `playwright-report` on failure (lines
356-359). There are no upload-artifact steps for PostgreSQL, Compose, Kind,
images, Python or Security results. V4-04 required work item 4 and acceptance
check 2 ask for recorded run IDs **and artifacts**; V4-05 owns the wider
evidence ledger and artifact publication.

**Next action:** add deterministic CI artifact uploads (machine-readable JSON
and logs, with `if-no-files-found: error` or explicit expected files) for
PostgreSQL, Compose, Kind, images/Playwright and security jobs; then record the
artifact names/links in this record and in the V4-05 ledger. Until then the
V4-04 artifact part of acceptance is not met, even though run `53204128134`
recorded job pass results. The security workflow run ID/evidence for the
implementation head is also not recorded here; record it or label it unverified.

### G3 — Full-stack and Go integration smoke scripts pin `0001_init.sql`

`scripts/full_stack_smoke.py:121` and `controlplane/scripts/integration_smoke.py:77`
set `AEGIS_MIGRATIONS_PATH` to the single file `migrations/0001_init.sql`.
Those smoke paths therefore do not exercise the Go migration directory or
`0002`..`0005` on a fresh database, even though Compose/Kind manifests point at
the migration directory.

**Next action:** switch both smoke scripts to the `migrations/` directory (or
add a fresh-database Go integration check) and rerun Compose/Kind/full-stack
checks; record the resulting run IDs and artifacts.

### G4 — No Python/Go migration parity assertion

Python discovery excludes `0005` from the version loop (explicit known
unversioned guard applied after the loop), while Go `migrationFiles` applies
every sorted `*.sql` file, including `0005`, via per-file `ApplyMigrationsFile`.
The difference is deliberate in the current code, but no test asserts that both
paths produce the same schema and version rows from a fresh database.

**Next action:** add a parity assertion or a written contract check comparing
the ordered file list/version rows from Python and Go on a fresh database, and
document any intentional difference (`0005` unversioned guard) in the V4-04
evidence record.

### G5 — V4-05 ledger and artifact links remain incomplete

`docs/EVALUATION.md`, `docs/RELEASE.md`, `docs/PROVENANCE.md`,
`docs/UPSTREAM_MAPPING.md`, `README.md` and the capability ledger still mix
historical and current statuses, and live adapter jobs remain opt-in. V4-04
evidence needs to land in the V4-05 ledger with pinned upstream SHAs and
explicit "not verified" labels.

**Next action:** after G1-G4, update the V4-05 evidence ledger and docs with
run IDs, artifact links, pinned SHAs and local-VM "not verified" labels. Run
fresh Wave 2 critics only after these items and any review fixes are recorded.

## Cap status

V4-04 remains open; Wave 2 remains open; V4-05 is partially updated. No
production-ready or reference-parity claim is made.
