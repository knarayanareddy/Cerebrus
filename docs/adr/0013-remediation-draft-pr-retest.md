# ADR-0013: Remediation, draft PRs and clean-retest policy

- Status: Accepted (v1.0)
- Date: 2026-12-29

## Context

Brief Phase 08 asks for a fix loop: validated finding → constrained patch → tests → human
review via draft PR → clean retest → `FIXED`. Agents must never merge, deploy or self-approve.
The v1.0 contract restricts the remediation state machine to `FIX_READY`,
`RETEST_REQUIRED` and `FIXED`.

## Decision

1. **Finding lifecycle transitions** (trusted `FindingService`):
   - `VALIDATED -> FIX_READY` only by the remediation worker after a verified patch.
   - `FIX_READY -> RETEST_REQUIRED` only explicitly (control plane/operator/worker job),
     never automatically by the fixer.
   - `RETEST_REQUIRED -> FIXED` only via a clean retest that ends `FIXED`; the control plane
     refuses a direct API transition with `409 TRANSITION_REQUIRES_AUTOMATION`.
   - `TRIAGE -> VALIDATED` is likewise automation-only over the API.
2. **Deterministic fixers only** (`aegis/remediation.py`): supported rule classes are
   `AEGIS-SECRET-001`, `AEGIS-DEBUG-001`, `AEGIS-TLS-001`, `AEGIS-XSS-001`. Other rules are
   rejected with `UNSUPPORTED_RULE`; no general-purpose or LLM-applied rewrite is allowed.
3. **Constrained patch**: fresh worktree copy; single narrow change per finding; constraints
   on max files/lines, allowed changed paths, no new dependency lines, secret scan and rule
   re-scan; generated regression test and project tests when present run in the sandbox;
   redacted evidence artifact stored; original source never modified in place.
4. **Draft PRs only** (`aegis/forge.py`): `LocalGitForge` creates a local branch named
   `aegis/fix-...` and `pr_body.md`; `GitHubDraftForge` uses `AEGIS_GITHUB_TOKEN` from the
   environment, checks that the head branch differs from the base and is not protected,
   creates blobs/tree/commit/tree/ref/PR with `draft: true`, verifies `draft: true`, and
   rolls back the ref on failure. It never calls merge, deploy, review, or branch-protection
   APIs, and never logs the token. Tokens are never stored in the repo or store.
5. **Retest** (`aegis/retest.py`, `FindingService._check_fixed`): runs against a clean
   source copy; requires a new COMPLETED run with fresh evidence from distinct actions/actors
   and an explicit comparison record (asset, target, tool versions, discovery digest,
   source-tree digest) plus a changed source digest. Outcomes: `FIXED`,
   `STILL_REPRODUCIBLE` (back to `VALIDATED`), `CANNOT_CONFIRM` (incomplete, error,
   environment mismatch, no fresh evidence). Retest wrapper evidence records `kind=retest`,
   `source_run_id` and the comparison, and the trusted check enforces it for wrapped runs.
6. **Queue**: the control plane stores remediation/retest jobs; the worker executes them
   with leases/heartbeat/reclaim and validates payloads and signed approvals/RoE.

## Consequences

- Only narrow, common secrets/debug/TLS/XSS cases are auto-fixed. Anything else is honestly
  rejected and remains for a human.
- Human review remains mandatory before merge and deployment; this repository contains no
  merge or deploy path.
- Retest of non-file/rule findings ends in `CANNOT_CONFIRM` rather than claiming a fix.
- The environment comparison is recorded as data, not guaranteed to be tamper-proof beyond
  the signed RoE/evidence chain.
