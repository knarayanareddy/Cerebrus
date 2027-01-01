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
- **CI matrix (V4-04 item 3, partial; G2 artifacts closed 2027-01-01):**
  CI run `53209291255` on head `d7aaec57` passed all 12 `ci.yml` jobs and
  published `postgres-tests` (`18429357016`), `compose-smoke` (`18429730738`),
  `kind-smoke` (`18428849928`) and `docker-images` (`18428853267`). Security run
  `53209291302` on the same head passed all 4 jobs and published
  `security-secret-scan` (`18428424339`), `security-dependency-scan`
  (`18429124345`), `security-image-scan` (`18429601543`) and
  `security-fuzz-long` (`18428114461`). Earlier CI run `53204128134` passed all
  12 jobs on code head `3cf0b041`. Local VM tests skip
  PostgreSQL/Podman/runsc/Docker/K8s and remain explicitly unverified locally.
- **Fix record:** Round-5 fixes and evidence are in
  `docs/reviews/v4-wave-1-round-5-fixes.md`. Remote branch head at the time of
  this update is `d7aaec57` (artifact workflow changes `310c2df1` and
  `b71a7441`, artifact tests `85573b0e`; temporary test workflow removed in
  `d7aaec57`).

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

### G2 — Closed (2027-01-01): CI success artifacts are published

`ci.yml` now captures and uploads deterministic artifacts for PostgreSQL,
Compose, Kind and Docker image checks. `security.yml` uploads artifacts for
secret, dependency, container-image and long-fuzz checks. Every upload uses
`if-no-files-found: error` and 7-day retention. `tests/test_release_artifacts.py`
asserts the required artifact names and fail-closed upload settings.

**Evidence:** head `d7aaec57`. CI run
[53209291255](https://github.com/knarayanareddy/Cerebrus/actions/runs/53209291255)
completed with success for all 12 jobs. Security run
[53209291302](https://github.com/knarayanareddy/Cerebrus/actions/runs/53209291302)
completed with success for all 4 jobs. Artifact links (GitHub REST metadata;
add `/zip` to download; expire 2027-01-08):

- `postgres-tests` (`18429357016`, 408 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429357016>
- `compose-smoke` (`18429730738`, 215 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429730738>
- `kind-smoke` (`18428849928`, 285 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428849928>
- `docker-images` (`18428853267`, 5007 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428853267>
- `security-secret-scan` (`18428424339`, 400 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428424339>
- `security-dependency-scan` (`18429124345`, 525 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429124345>
- `security-image-scan` (`18429601543`, 5208 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18429601543>
- `security-fuzz-long` (`18428114461`, 1555 B): <https://api.github.com/repos/knarayanareddy/Cerebrus/actions/artifacts/18428114461>

No further G2 work remains.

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

**Next action:** G1 and G2 are closed; finish G3-G4, update the remaining V4-05
ledger rows and docs with pinned SHAs and local-VM "not verified" labels. Run
fresh Wave 2 critics only after these items and any review fixes are recorded.

## Cap status

V4-04 remains open for G3-G5; Wave 2 remains open; V4-05 is partially updated.
No production-ready or reference-parity claim is made.
