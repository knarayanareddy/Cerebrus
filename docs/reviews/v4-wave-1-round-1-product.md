# V4 Wave 1 — Round 1 Product & Provenance Review

Date: 2027-01-01. Reviewer: fresh independent Product & Provenance critic.
Scope: current local working tree over committed base HEAD
`3ae4344a14ea38024f33883cc1947a83ab6d2419` (`freebuff/186f5358ba4d2835c4843a04`),
including the untracked `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`,
`docs/reviews/v3-wave-2-round-5-product-rerun.md`, the README/docs truth
updates, V4-03 runtime preflight/K8s changes and V4-04 Python migration
discovery changes. The three 2027-01-01 ZIP dashboards were checked under
`/tmp/zips/z1`..`z3` (Review A `reviewData.ts`, Review B `App.tsx`, Review C
`App.tsx`). Base branch work and V3 records are out of scope except where V4
docs reference them.

Known facts checked: V4-02 was deliberately reverted (not implemented) pending a
cross-cutting validated/remediation/benchmark contract update; V4-03 is partial
(startup crypto/sandbox preflight and K8s network settings; parser
isolation/rootless/container runner remain open); V4-04 migration discovery is
implemented and unit-tested locally, while live PostgreSQL is skipped in this
VM. The Product critic ran
`python3 -m unittest tests.test_release_artifacts tests.test_pgstore`:
41 tests ran, 7 PostgreSQL tests skipped, result `OK` (11.19 s).

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Three-ZIP coverage and deduplication | 9/10 | All Review A `STR/DEF/IMP`, Review B issues/improvements 1–6 and Review C risks/phases are mapped in `docs/ROADMAP_V4.md`, with overlaps merged into 13 items. |
| Ordering-conflict resolution | 9/10 | Truth/proof semantics and security foundations precede capability work; data/live verification follow; benchmark is last, with explicit rationale. |
| Current-file and acceptance-check mapping | 7/10 | Files are mostly accurate, but V4-04's required fresh-PostgreSQL acceptance test is absent and its migration loop duplicates the 0005 apply path. |
| Docs truth and provenance | 8/10 | Top-level README, capability tables and V4 docs are honest about partial/capped status, no production/parity/better-than-four claim, and stable docs-only-push provenance; one current-status row still cites an older tree's full-suite result without a V4-tree validation summary. |
| Expert panel and review-loop setup | 7/10 | Domain experts, three fresh critics, records, fix rounds and stop rule are defined, but the ownership table contradicts the roadmap and actual Wave 1 diff for `aegis/cli.py` and `aegis/worker.py`. |
| Delivered change-set honesty | 8/10 | V4-02 is clearly recorded as reverted/open and V4-03 caps are explicit; V4-04 wording should reserve "implemented" until the fresh-DB acceptance check exists. |

## 2. Findings

### V4R1-P-1 — Medium — V4 expert ownership map omits `aegis/worker.py` and contradicts the Wave 1 `aegis/cli.py` edit

- **Where:** `docs/EXPERTS_V4.md:33-42` (ownership table), `docs/EXPERTS_V4.md:47-53`
  (handoff table), `docs/ROADMAP_V4.md:219-227` (V4-03 Files), and the current
  diff (`git diff --stat aegis/cli.py aegis/worker.py`: `aegis/cli.py` +10,
  `aegis/worker.py` +11).
- **Evidence:** `EXPERTS_V4.md` §2 states "one-writer-per-file" ownership. The
  Runtime & Crypto row (`EXPERTS_V4.md:35`) owns `aegis/crypto.py`,
  `aegis/sandbox.py`, `aegis/tools.py`, `aegis/runner.py`,
  `aegis/sessions.py`, Dockerfiles, K8s and tests, but does NOT list
  `aegis/worker.py` or `aegis/cli.py`. `aegis/worker.py` is not listed in any
  expert row. `aegis/cli.py` is assigned to Planner & Autonomy (`V4-09`,
  `EXPERTS_V4.md:39`) and Delivery & Adoption (`V4-12`, `EXPERTS_V4.md:41`),
  while V4-03 roadmap Files (`docs/ROADMAP_V4.md:223`) lists both `aegis/worker.py`
  and `aegis/cli.py`. The Wave 1 Runtime & Crypto implementation edited both
  files (`aegis/cli.py`, `aegis/worker.py`) without an ownership row or
  handoff entry. The handoff table (`EXPERTS_V4.md:47-53`) has no `aegis/cli.py`
  or `aegis/worker.py` row.
- **Why it matters:** The V4 panel's central safety rule is disjoint ownership
  across parallel implementers. A missing/contradictory owner makes the
  "one-writer-per-file" contract unenforceable, and a later expert can overwrite
  the Wave 1 startup preflight while believing it owns `aegis/cli.py`.
- **Required fix:** Add `aegis/worker.py` to the Runtime & Crypto row and add an
  explicit Wave 1 handoff row for `aegis/cli.py` (Runtime & Crypto for V4-03
  startup preflight; Delivery & Adoption/Planner & Autonomy only in their later
  waves via orchestrator), and for `aegis/worker.py`. Keep the file lists
  consistent with `docs/ROADMAP_V4.md` V4-03/V4-09/V4-12.
- **Acceptance check:** `grep -n "worker.py\|cli.py" docs/EXPERTS_V4.md` shows
  both files in the owner/handoff tables; no file edited in the Wave 1 diff is
  absent from §2/§2a.

### V4R1-P-2 — Medium — V4-04 claims implementation before the required fresh-PostgreSQL acceptance test, and the discovery loop double-applies migration 0005

- **Where:** `docs/ROADMAP_V4.md:238-270` (V4-04 required work step 2 and
  acceptance checks), `docs/ROADMAP_V4.md:660-663` and
  `docs/EXPERTS_V4.md:107` (status "implemented and unit-tested"), `aegis/pgstore.py:42-65`,
  `aegis/pgstore.py:268-317`, `tests/test_pgstore.py:55-69`.
- **Evidence:** V4-04's required work says "Add a fresh-PostgreSQL test that
  applies every migration from scratch via the Python worker path and checks
  planner, identity and audit-gap objects." The only new tests are
  `MigrationDiscoveryTests` (`tests/test_pgstore.py:56-69`), which check filename
  discovery and missing-directory failure without a database. The PostgreSQL
  test class is skipped in this VM (7 skipped), so no fresh-DB acceptance exists
  yet. Also `_discover_migrations()` includes `0005_audit_gaps_append_only.sql`
  (`aegis/pgstore.py:42-65`), but `migrations/0005_audit_gaps_append_only.sql`
  deliberately does not insert a `schema_migrations` row, so the loop
  (`aegis/pgstore.py:271-317`) applies 0005 inside the discovery loop and then
  applies `_AUDIT_GAP_MIGRATION` again at line 317 on every schema ensure.
  It is idempotent today, but the version/loop contract is muddled and the
  acceptance test that would catch drift is absent.
- **Why it matters:** The review's top High database finding (`DEF-01`) is
  migration drift that breaks standalone Python workers on a fresh PostgreSQL
  instance. Discovery-only unit tests do not prove 0003 planner tables or 0004
  identity columns exist after `_ensure_schema()`, and the docs say "implemented"
  when the acceptance check is still open. A future non-idempotent 0005+ file or
  ordering bug would slip through.
- **Required fix:** Add a real fresh-DB migration test (skip cleanly only when
  PostgreSQL is unavailable) that creates a clean database/database schema,
  constructs `PostgresStore`, and asserts `schema_migrations` contains
  `0001`..`0004`, `planner_goals`/`planner_intents`/`planner_facts` exist,
  `users.mfa_enabled`/`mfa_secret` exist, and the `audit_gaps_immutable` trigger
  exists. Exclude 0005 from the versioned discovery loop (keep the explicit
  idempotent append-only apply once) or give it a documented versioned handling.
  Until the fresh-DB test runs in CI/with PostgreSQL, keep V4-04 status wording
  as "discovery implemented; fresh-DB verification pending" rather than
  "implemented and unit-tested".
- **Acceptance check:** With PostgreSQL available, the new fresh-DB test passes;
  locally it is visibly skipped with the reason; `python3 -m unittest
  tests.test_pgstore` passes/skips cleanly; `aegis/pgstore.py` applies 0005 once.

### V4R1-P-3 — Low — README current-status row cites an older tree's full-suite result without showing the V4 tree's validation state

- **Where:** `README.md:31-35` ("Current status (2027-01-01)" -> "Local full
  suite on fixed tree `0276f1c9`: 1203 tests OK (15 skipped)").
- **Evidence:** The row is under "Current status (2027-01-01)" but the working
  tree now includes V4 runtime/preflight and migration changes; the cited test
  number is from an earlier tree and there is no adjacent note that V4 changes
  have only focused tests (e.g. 173 focused tests and 41 release/pgstore tests in
  this cycle) or that the full suite on the V4 tree is not recorded yet.
- **Why it matters:** A reader can misread an old-tree full-suite result as
  evidence for the new tree. The text does name `0276f1c9`, so this is a clarity
  issue rather than a false claim.
- **Required fix:** Keep the historical `0276f1c9` result labeled historical and
  add the current V4-tree verification line (or point to the upcoming V4 review
  record) without claiming a full-suite pass that did not happen.
- **Acceptance check:** README "Current status" distinguishes the historical
  full-suite tree from the current V4-tree checks.

### V4R1-P-4 — Low — Wave 2 is marked in progress while Wave 1 remains open without recording the parallel-work exception

- **Where:** `docs/EXPERTS_V4.md:96-107` (loop rule steps 1–7 and wave tracker),
  `docs/ROADMAP_V4.md:657-663`.
- **Evidence:** §4 step 1 says the orchestrator picks a wave and closes it before
  moving on; the tracker marks Wave 1 in progress with V4-02 reverted while
  Wave 2 (V4-04/V4-05) is also "In progress" and an implementation diff exists.
  The docs do not state that V4-04 was started in parallel as an allowed
  exception.
- **Why it matters:** Process ambiguity makes it unclear which wave's critics
  own which changes and when a wave can close.
- **Required fix:** Either move the V4-04 wording back to "started in parallel;
  does not close Wave 2 until Wave 1 closes" or add an explicit rule/exception
  in §4 allowing non-overlapping Wave 2 data work in parallel.
- **Acceptance check:** `docs/EXPERTS_V4.md` §4 and §5 agree on whether parallel
  waves are allowed; tracker reflects that rule.

## 3. What was NOT verified

- No Docker, Compose, Kubernetes, Go, console or Playwright job was run by this
  reviewer; CI was not rerun on this local working tree.
- Live PostgreSQL was not available (7 `test_pgstore` tests skipped), so the
  fresh-DB migration acceptance path could not be exercised.
- The full Python suite on this V4 working tree was not completed by this
  reviewer; only `tests.test_release_artifacts` and `tests.test_pgstore` were run
  (41 tests OK, 7 skipped).
- Review A's later-profile upstream repo facts (stars, other repos' commits) and
  any external benchmark/number were not independently re-verified; they are
  treated as dashboard inputs.
- V4-06..V4-13 are roadmap-only and were not implemented or verified here.

## 4. Verdict

CHANGES REQUIRED
