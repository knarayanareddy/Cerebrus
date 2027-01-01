# V4 Wave 1 — Round 2 Product & Provenance Review

Date: 2027-01-01. Reviewer: fresh independent Product & Provenance critic. Scope:
local HEAD `03f9e1bee21bfc1d94495bb3d48a44a872dd1adb` on branch
`freebuff/186f5358ba4d2835c4843a04` over committed base `3ae4344a` (clean tree).
Reviewed `docs/ROADMAP_V4.md`, `docs/EXPERTS_V4.md`,
`docs/ARCHITECTURE_V4_ADDENDUM.md`, `README.md`, `docs/{EVALUATION,PROVENANCE,RELEASE,UPSTREAM_MAPPING,OPERATIONS}.md`,
the three 2027-01-01 ZIP review dashboards (extracted under `/tmp/zips/z1..z3`),
and `docs/reviews/v4-wave-1-round-1-{security,assurance,product}.md` plus
`docs/reviews/v4-wave-1-round-1-fixes.md`. The reviewer did not implement any
V4 code or fixes.

Checks run by this reviewer:
`python3 -m unittest tests.test_release_artifacts tests.test_pgstore` ->
`Ran 41 tests in 11.760s`, `OK (skipped=7)`; `git diff --stat 3ae4344a..HEAD`
shows 39 files changed with code changes under `aegis/`, `benchmarks/`,
`deploy/`, `tests/`.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Three-ZIP coverage and deduplication | 9/10 | Review A `STR/DEF/IMP`, Review B issues/improvements 1–6, and Review C risks/phases remain mapped to 13 V4 items; overlaps are merged. |
| Ordering-conflict resolution | 9/10 | Truth/proof semantics and security foundations precede capability; data/live verification follows; benchmark is last with explicit rationale. |
| Current-file and acceptance-check mapping | 8/10 | Files and acceptance checks are mostly accurate; V4-04 status now says fresh-DB/CI verification pending rather than implemented. |
| Docs truth and provenance | 5/10 | Round-1 README historical labeling and V4 status fixes landed, but docs still say commits after `1f3d3b64` are docs-only and Wave 2 code is unchanged, while local V4 commits change many code files after that snapshot. |
| Expert panel and review-loop setup | 6/10 | `worker.py`/`cli.py` ownership was fixed, and the parallel Wave 2 exception is explicit, but remaining Wave 3 file overlaps still contradict the one-writer rule. |
| Round-1 fix honesty | 7/10 | Fix record discloses open caps, but its opening claim "addresses every High and Medium finding" conflicts with the open High parser-isolation cap in `aegis/remediation.py`. |
| Delivered change-set honesty | 8/10 | No production/parity/better-than-four claim; Wave 1 stays open; V4-04 and V4-03 caps are labeled. |

## 2. Findings

### V4R2-P-1 — Medium — "Docs-only commits after `1f3d3b64`" provenance is now false for the V4 code commits

- **Where:** `README.md:37`, `README.md:56`, `README.md:60`;
  `docs/RELEASE.md:7`; `docs/EVALUATION.md:7-9`;
  `docs/UPSTREAM_MAPPING.md:31`; context in
  `git diff --stat 3ae4344a..HEAD`.
- **Evidence:** These rows say variants of "Docs-only commits after `1f3d3b64`
  change only documentation files ... Wave 2 code files are unchanged."
  Local HEAD `03f9e1be` is a descendant of `1f3d3b64` and changes code files:
  `aegis/agents.py`, `aegis/findings.py`, `aegis/tools.py`, `aegis/sandbox.py`,
  `aegis/crypto.py`, `aegis/pgstore.py`, `aegis/runner.py`, `aegis/retest.py`,
  `aegis/report.py`, `aegis/worker.py`, `aegis/cli.py`, `benchmarks/run_benchmark.py`,
  `deploy/docker/worker.Dockerfile`, `deploy/k8s/*.yaml`, and tests. No CI or
  Security run exists for this V4 code tree; the only recorded runs
  (`53143927342`/`53143927358`) are for the earlier Wave 2 snapshot
  `ae8faad1`/`1f3d3b64`.
- **Why it matters:** A provenance record must not tell an audit reader that
  code is unchanged after the verified snapshot when V4 changes behavior
  (proof levels, scanner isolation, migrations, benchmark thresholds) on top of
  that snapshot. This is the same stale-provenance class as the earlier
  Wave 2 finding and will become false again on the next V4 push.
- **Required fix:** Rewrite the provenance rows in README, `docs/RELEASE.md`,
  `docs/EVALUATION.md` and `docs/UPSTREAM_MAPPING.md` so they say: the
  historical Wave 2 code snapshot `ae8faad1` at head `1f3d3b64` passed CI
  `53143927342`/Security `53143927358`; later docs-only commits after
  `1f3d3b64` kept that Wave 2 code, but the current V4 tree
  (`03f9e1be`/later V4 commits) includes unverified V4 code changes and has
  focused tests only, not CI/Security on that code. Point to branch Actions
  history for the current head's runs, and do not claim V4 code is unchanged
  after `1f3d3b64`.
- **Acceptance check:** `grep -rn "Docs-only commits after .*Wave 2 code files
  are unchanged\|Later docs-only commits keep the same Wave 2 code" README.md
  docs/*.md` has no claim that covers V4 code commits; README and docs name the
  unverified V4 code state honestly; `tests.test_release_artifacts` passes.

### V4R2-P-2 — Medium — Wave 3 expert ownership still has overlapping writers for `tools_active.py` and `static_analysis.py`/`taint_analysis.py`

- **Where:** `docs/EXPERTS_V4.md:34`, `docs/EXPERTS_V4.md:35`,
  `docs/EXPERTS_V4.md:37`, `docs/EXPERTS_V4.md:38`, `docs/EXPERTS_V4.md:48`;
  `docs/ROADMAP_V4.md:639-641` (Wave 3 includes V4-06, V4-07, V4-08, V4-11).
- **Evidence:** The one-writer-per-wave rule (`docs/EXPERTS_V4.md:20-30`) is
  still contradicted by the tables:
  - `aegis/tools_active.py` is listed under **Verification Semantics**
    (`EXPERTS_V4.md:34`, V4-08) and under **Browser & Traffic**
    (`EXPERTS_V4.md:37`, "browser/proxy handlers", V4-06), and line 48's
    handoff table assigns `tools_active.py` only to Verification Semantics
    with no Browser & Traffic entry. Both V4-06 and V4-08 are Wave 3.
  - `aegis/static_analysis.py` and `aegis/taint_analysis.py` are listed under
    **Runtime & Crypto** (`EXPERTS_V4.md:35`, "scanner hooks", V4-03/V4-08) and
    under **Tooling & Autofix** (`EXPERTS_V4.md:38`, V4-07/V4-11), both active
    in Wave 3.
- **Why it matters:** The round-1 fix corrected `worker.py`/`cli.py` but left
  the same ownership defect on other files. Two Wave 3 experts could write the
  same handler/scanner files; the one-writer safety rule is unenforceable.
- **Required fix:** Add explicit Wave 3 handoff rows in `docs/EXPERTS_V4.md`
  §2a: assign `tools_active.py` to one writer per Wave 3 item (for example
  Verification Semantics for proof handlers, Browser & Traffic for browser/proxy
  handlers only via orchestrator, or a single Wave 3 owner with a sub-scope
  note), and assign `static_analysis.py`/`taint_analysis.py` to one Wave 3
  owner (Tooling & Autofix for V4-07/V4-11; Runtime & Crypto only Wave 1
  scanner-hook use, with later changes via orchestrator). Keep the §2 rows
  consistent with the handoff table.
- **Acceptance check:** `grep -n "tools_active.py\|static_analysis.py\|taint_analysis.py"
  docs/EXPERTS_V4.md` shows one Wave 3 writer for each file or an explicit
  handoff row; no Wave 3 file has two unqualified owners.

### V4R2-P-3 — Low — Fix record opening says every High/Medium finding is addressed while a High parser-isolation cap remains open

- **Where:** `docs/reviews/v4-wave-1-round-1-fixes.md:13` ("addresses every
  High and Medium finding") versus lines 44–47 ("Open cap: `aegis/remediation.py`
  still calls `scan_text`/`ast.parse` on source text in the trusted worker")
  and lines 57–59 (open rootless/container/AppArmor caps).
- **Evidence:** The record discloses the open caps, but the opening sentence
  overstates closure. `docs/ROADMAP_V4.md:660-668` correctly says Wave 1 stays
  open.
- **Required fix:** Change the opening to "addresses the round-1 findings with
  the caps recorded below" and state explicitly that V4R1-S-2/V4R1-A-2 is only
  partially closed until the remediation scanner hook is moved to the sandbox.
- **Acceptance check:** The fix record and roadmap status agree that Wave 1 is
  open and the remediation scanner hook is a remaining High cap.

### V4R2-P-4 — Low — Roadmap status still says "fix round 1 is in progress" after fix round 1 was committed and round 2 started

- **Where:** `docs/ROADMAP_V4.md:657-660`.
- **Evidence:** Round-1 fix records exist and local HEAD `03f9e1be` contains the
  fix tree; status line still says "fix round 1 is in progress" and says round 2
  is pending/not recorded.
- **Required fix:** Update status wording after round 2 records are written
  (e.g. "round 1 fixes committed; round 2 review recorded; remaining caps ...").
- **Acceptance check:** Roadmap status matches the latest review/fix records.

## 3. What was NOT verified

- Full Python suite on consolidated HEAD `03f9e1be`: not rerun by this reviewer;
  the recorded fix-round targeted run was 112 tests OK (8 skipped), and the
  fix expert ran focused suites (230/105/65 tests OK). The reviewer ran
  `tests.test_release_artifacts` + `tests.test_pgstore` (41 tests OK, 7 PG
  skipped).
- Live PostgreSQL fresh-schema test, native `cryptography` runtime, real
  Docker/Compose/Kind/K8s, rootless Podman/gVisor/AppArmor/SELinux, and external
  targets.
- V4 code CI/Security run: none exists for local `03f9e1be`; only the historical
  Wave 2 snapshot CI/Security runs are recorded.
- `docs/ROADMAP_V4.md` was checked against all three ZIP dashboards for
  coverage/mapping and against the round-1 fixes for truth; no external
  reference projects were executed.

## 4. Verdict

CHANGES REQUIRED
