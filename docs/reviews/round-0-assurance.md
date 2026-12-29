# Round 0 — Correctness & Assurance review of the v0.1 MVP plan

Reviewer: Correctness & Assurance (original expert panel)
Scope: `docs/ARCHITECTURE_MVP.md`, `aegis/models.py`, requirements in `roadmap-app/src/data.ts` (phases 00–08), capability matrix, risk tiers, evaluation rows.

## 1. Verdict

**Revise before implementation hand-off; then proceed.** The spine is faithful to the brief: one taxonomy, signed RoE, deterministic gate, hash-bound evidence, independent verifier, coverage ledger, bounded specialists. But several assurance rules exist only as prose for the agents to "do the right thing", not as checks in trusted code. As written, the contract lets a caller reach `VALIDATED` and `FIXED` without real independent proof, lets a completed run with blocked objectives or untested assets exit `EXIT_CLEAN`, and does not persist the limits it calls "hard". These are exactly the promise-vs-reality gaps the brief warns about ("never simulate policy checks, finding verification"). Fix items marked **blocker** and **high** in the contract first.

## 2. Findings and required changes

### A. Finding verification and lifecycle

**A1 — blocker — VALIDATED is not enforced in the domain layer.**
`FindingService.transition(..., independent_verifier=True)` is a caller-supplied boolean. The contract never attaches the Verifier's own evidence, never requires a verification action different from the discovery action, and never sets `validated_run_id` (the field exists but no parameter fills it).
Required: `transition` takes `verification_evidence_refs: list[str]` and `run_id: str | None`, and `to VALIDATED` requires all of:
- `verified_by`/`actor` differs from `finding.created_by`;
- `proof_level >= REPRODUCED`;
- at least one verification evidence ref that is not in the discovery evidence set, exists, and is hash-valid;
- the verification evidence artifact's `source.action_id` differs from every discovery evidence artifact's `source.action_id` (and from `verification_action_id` if passed);
- verification refs are appended to `evidence_refs` and the run id stored in `validated_run_id`.
`independent_verifier` alone must not be sufficient.

**A2 — blocker — FIXED is trivially satisfiable.**
`environment_matches is True` is a boolean the caller asserts. "Clean rebuild" and "matching environment" (brief Phase 07/08 DoD) are not modelled. `retest_run_id` is not checked to exist, be COMPLETED, belong to the same engagement/tenant, or come from a run against a different build/commit.
Required: runs persist an `environment` record (asset, target URL, source content digest or commit, tool manifest versions). `transition(to FIXED)` requires `retest_run_id` to exist as a COMPLETED run in the same engagement, differ from `discovered_run_id`, have an environment record matching the discovery run on every field, include non-empty hash-valid retest evidence, and at least one fresh proof at `>= REPRODUCED`. Replace the boolean with the server-side comparison result, or require both and document that the service not the caller computes it. Add finding fields `retest_environment_digest` and `discovery_environment_digest` (or in history) so the third-party reviewer can check the comparison.

**A3 — blocker — proof level and severity can be manipulated.**
- `transition(..., proof_level=...)` can downgrade a finding (VALIDATED/REPRODUCED -> FIX_READY/OBSERVED). Reject any decrease (`PROOF_LEVEL_DOWNGRADE`).
- `create_finding` accepts any `proof_level`; a caller can create a finding at `REPRODUCED` and skip the proof gate. New findings must be created at `OBSERVED` only (raise `INVALID_PROOF_LEVEL` otherwise).
- `severity_override` is allowed for any `actor` string. Only human/operator actors may override, with a non-empty reason; agents get `SEVERITY_OVERRIDE_FORBIDDEN`. Record the previous severity too.

**A4 — blocker — evidence ownership is not checked.**
`create_finding` checks that evidence ids exist in `store` collection `evidence`, but not that the artifact is in the same engagement and tenant. A finding in engagement A can cite engagement B's evidence (and bundle export copies whatever list it is given). This breaks the tenant-isolation and evidence-integrity blockers.
Required: `create_finding`, `transition`, and `export_bundle` must reject evidence whose `engagement_id` or `tenant_id` differs (`EVIDENCE_NOT_FOUND` or `CROSS_TENANT_EVIDENCE`). `list(engagement_id, tenant_id)` must filter both.

**A5 — high — evidence integrity is anchored only in one metadata copy.**
`EvidenceStore.verify` compares file hashes to passed metadata only. If the store row and the `meta/<evidence_id>.json` copy are both tampered with, `verify` still passes; bundle `manifest.json` hash entries are checked against files, but there is no check that the bundle manifest's artifact records equal the persisted metadata. Required: `verify` checks raw and redacted files against the artifact record **and** against the persisted `meta/<evidence_id>.json` (mismatch -> False); `verify_bundle` requires each artifact's `sha256`/`redacted_sha256` to match the metadata copy when present, requires the redacted file when `redacted` is True, and requires `sha256 != redacted_sha256` when `redacted` is True and text was changed (or record `redaction_applied` explicitly). Fail closed on any I/O error or malformed JSON.

**A6 — high — Verifier can "confirm" a different condition.**
Prose says "confirm the same `rule_id` is still reported". A second, different `eval()` in the same file re-fires the rule and validates the first finding; a second `http.observe` could confirm any missing header while the finding is about another one.
Required: confirmation must match the finding's own fingerprint: `rule_id` **and** file **and** line/sink (or normalized snippet hash) for file findings; header/cookie name and evaluated condition for HTTP findings. On mismatch -> `CANNOT_CONFIRM` with reason `NOT_REPRODUCED`, not `VALIDATED`.

**A7 — high — discovery from static rule re-firing is not dynamic reproduction.**
Re-running the same deterministic scanner proves the scanner is deterministic; it does not demonstrate impact (brief: proof levels must not equal model confidence, and high-severity claims need a second method or independent reviewer). Acceptable for v0.1 if stated: deterministic independent re-derivation from the raw artifact is "corroboration by tool", record proof as `REPRODUCED` only for conditions re-derived from the target (HTTP re-observation) or from raw source (re-scan with location match), and require the report to show proof level. State this rubric in the contract and report. Do not describe static findings as "exploited" or "impact demonstrated".

**A8 — blocker — dedup is caller-controlled and lifecycle-blind.**
- `create_finding(..., dedup_key=...)` lets a caller pass an arbitrary key, so an agent can merge distinct findings or split duplicates. Trusted code must own identity: ignore or reject caller `dedup_key`; compute from trusted fields only (`tenant`, `engagement`, `asset`, `vulnerability_class`, `rule_id`/condition, file, normalized sink/condition key, not title, not severity). State the exact formula.
- The formula mentions `normalized_sink` but no rule produces it; decide whether line is in the key. Two `eval()` calls in one file must not collapse into one finding, and a shifted line number between runs must not create a duplicate. Recommended key: `sha256(asset | class | rule_id | file | sink_fingerprint)` where `sink_fingerprint` is the normalized matched expression/condition (e.g. header name), and `location.line` is stored but excluded; if two identical sinks exist in one file, disambiguate with an occurrence index.
- Dedup lookup must be scoped to the same engagement and tenant.
- Re-discovery of a non-DRAFT finding is undefined: a new run finding the same dedup key on a `CANNOT_CONFIRM`, `FIXED`, `FALSE_POSITIVE` or `ACCEPTED_RISK` finding returns it and merges evidence, but no transition reopens or flags it. Required: define behaviour. Recommended: on re-discovery of `CANNOT_CONFIRM` -> `TRIAGE` with reason `REDISCOVERED`; re-discovery of `FIXED` records a regression and moves `FIXED -> RETEST_REQUIRED` with reason `REINTRODUCED` (do not silently merge); re-discovery of `FALSE_POSITIVE`/`ACCEPTED_RISK` records evidence and leaves status, appends history. At minimum every merge appends a history entry with run id.

### B. Policy, scope, approvals

**B1 — blocker — policy does not bind the action to the RoE's engagement/tenant.**
`evaluate_action` never checks `action.engagement_id == roe.engagement_id` or `action.tenant_id == roe.tenant_id`. A RoE can authorize an action recorded under another engagement.
Required: add reason codes `ENGAGEMENT_MISMATCH`, `TENANT_MISMATCH`; DENY when they differ.

**B2 — blocker — audit-before-execution is not fail-closed.**
The broker must call `store.record_decision` before executing, but the contract does not say what happens when that write fails. Required: if recording the decision event raises, do not execute the tool; return status `error` with code `AUDIT_WRITE_FAILED`; count nothing as executed. Same for the `action.executed`/`action.failed` write guarantee: if evidence persistence or artifact save fails after a tool ran, report `error` (never `executed`), still record `action.failed`, still count the budget.

**B3 — blocker — budget and supervisor limits reset on restart.**
The contract says resume "keeps budget/findings" but never says the broker persists `BudgetState` after every action and reloads it. `Supervisor` counters are in-memory; a resumed run starts limits from zero. Required: broker loads budget from `store.load_budget(engagement_id)` on construction and `save_budget` after every executed/failed action and after approval consumption (before returning); supervisor state (action count, fingerprint counts, turns without progress, tokens, cost, started_at) is persisted per run (e.g. collection `runs`, id `supervisor:<run_id>`) or recomputed from the decision/event log on resume. Test resume after crash with a loop fixture: limits must still trip.

**B4 — high — approval replay and `APPROVAL_INVALID`.**
`APPROVAL_INVALID` is in the catalog but no rule emits it, and approval consumption is not atomic. Required: if a matching approval exists for `(engagement_id, action_hash, roe_revision)` but is consumed or expired, emit `APPROVAL_INVALID` with `R2_APPROVAL_REQUIRED` (or `R3_APPROVAL_REQUIRED`); consumption happens under the broker lock together with the decision record so two identical actions cannot both consume one approval. A matching approval from a different RoE revision is `APPROVAL_INVALID` + `R2_APPROVAL_REQUIRED`. R2 approval with `strength=strong` is acceptable; R3 requires `strong`.

**B5 — high — `roe_verified` is a trusted boolean from the caller.**
Broker takes `roe_verified: bool`. Any caller can construct a broker with `roe_verified=True` and an unsigned RoE. Policy cannot check HMAC without the key. Acceptable only if the broker requires the key (or a `verify_roe` callable) and computes verification itself; recommend `ActionBroker(..., signing_key: bytes | None)` or `roe_verifier: Callable[[RoE], bool]` and refuse construction with `roe_verified` True unless verification succeeds. At minimum document it as a trust boundary and test that the runner derives it from `verify_roe` (tampered RoE content -> exit 3, zero actions recorded as executed).

**B6 — high — scope/target parsing edge cases.**
Required behaviours and tests: host comparison case-insensitive; trailing-dot FQDN handled (`evil.test.` equals `evil.test`) or denied; URL userinfo (`http://app.test@evil.test/`) parsed with host `evil.test`; `is_forbidden_ip` overrides include lists (an included `169.254.0.0/16` or literal `169.254.169.254` still yields `PROHIBITED_TARGET`); `http.observe` denies when **any** resolved IP is forbidden or excluded (DNS rebinding), not just when the first is allowed; redirects re-checked with `check_redirect` and capped at 3; only GET/HEAD and no body.

**B7 — high — path containment for source tools.**
`validate_relative_path` rejects `..` and absolute paths, but symlink escape and Windows drive/backslash forms are not mentioned. Required: also reject `\` and drive prefixes; tool handlers resolve `realpath(root / path)` and require containment inside `realpath(root)`; `source.list` must not follow symlinked directories out of the root. Tests for symlink-to-`/etc/passwd` and `..%2f` style names.

**B8 — high — secrets can reach findings, reports, and the store unredacted.**
`code.scan` snippets and descriptions (e.g. `AEGIS-SECRET-001` source line) are stored on the finding and written to `report.md`/`findings.json`. Only evidence is redacted. Required: apply `redact_text` + `truncate_text` to every agent-produced snippet/description/question before it is persisted in `findings`/`observations` and before any report. Test: lab `API_KEY` value never appears in any file under the run directory except the sealed raw evidence blob.

**B9 — medium — decision records lack tool version and requesting actor.**
Brief Phase 02 requires actor, policy version, normalized action hash, timestamp on every allow/ask/deny. Add the requesting actor (`action.actor`), tool version, and target summary to the decision event payload/`PolicyDecision.detail`. `ROE_SIGNATURE_INVALID` should also be emitted when status is `APPROVED` but the signature is missing/garbled, and `ROE_NOT_APPROVED` for `DRAFT`/`REVOKED` (state exact code matrix in the catalog).

**B10 — medium — RoE immutability details.**
`revise_roe(**changes)` must reject changes to `engagement_id`, `tenant_id`, `schema_version`, and must not accept `revision`/`status`/signature overrides from the change set. Window check should define inclusivity (`starts_at <= now <= ends_at`, or state end-exclusive). Approvals and decision events store `roe_revision`; changing RoE revision must make old approvals non-matching (test).

**B11 — medium — `decisions` documents are mutable/deletable in SQLite.**
Events are append-only (triggers), but `documents` rows for `decisions` can be updated or deleted with `put`/`delete`. Either block UPDATE/DELETE for collection `decisions` in the store or state that events are the authoritative decision record and tests read events. Low cost: make decisions append-only too.

### C. Coverage, supervision, exit semantics

**C1 — blocker — a run can be incomplete and still exit `EXIT_CLEAN`.**
Runner computes exit code only from confirmed findings >= `fail_on`. If the supervisor terminated an agent (`LOOP_DETECTED`, `STALL_DETECTED`, `ACTION_BUDGET_EXCEEDED`), an objective is `BLOCKED`, coverage `unaccounted` is non-empty, or actions are `pending_approval`, the run still returns 0. This violates gate G9 ("Automation never converts uncertainty or infrastructure failure into a green security result").
Required: add a documented `EXIT_INCOMPLETE = 6`. Exit precedence: infrastructure error (1) > policy denial (3) > cancelled (4) > incomplete (6) > findings (2) > clean (0). An objective terminated by the supervisor is `BLOCKED` (not `DONE`); coverage unaccounted for a COMPLETED run forces 6; unresolved `pending_approval` actions that would have covered an expected direction leave it `blocked` with note and force 6. Paused runs: define and document an exit code (`EXIT_PAUSED = 7` or reuse 6); never 0. `fail_on` must be validated against `SEVERITY_ORDER` -> exit 5. `run-manifest.json` must include `expected_coverage`, `coverage_unaccounted`, and `incomplete_reasons`.

**C2 — blocker — coverage can be trivially satisfied.**
`unaccounted(engagement_id, expected)` takes `expected` from the caller; passing `{}` always yields zero. Contract says expected is `{source_asset or target: directions}` — "or" is wrong when both exist. Asset identity for the URL direction is unspecified.
Required: runner builds expected coverage deterministically from the run inputs: `{source_asset: ["source_review"]} ∪ {host_of(target_url): ["passive_http"]}`; both when both exist. Directions are constants. `record()` enforces: `covered` requires at least one valid evidence ref; `blocked`/`skipped` require non-empty `note`; unknown state rejected; state changes append history so an earlier `covered` cannot be silently replaced by `skipped`. `summary` includes states so the report can explain each asset.

**C3 — high — supervisor semantics are ambiguous and partly in-memory.**
- Exact counting is unclear ("1st repeat beyond limit: intervention; at limit: terminate"). Specify: at most `max_identical_actions` executions of one fingerprint are allowed; the next attempt is terminated with `LOOP_DETECTED`; an intervention entry is recorded when the 2nd identical attempt is seen. Same for `max_actions` (allow `<= max_actions` executions; the next terminates).
- Duplicate detection counts only **consecutive** identical actions. A loop alternating A, B, A, B is never caught. Count identical fingerprints across the run (per-run frequency cap), keep consecutive count only for the intervention note.
- `record_progress(evidence_id)`: any non-None id resets the stall counter, including a duplicate of an earlier evidence id. Required: pass the evidence content digest (or evidence id + newness flag); only a digest not seen before resets; a duplicate or None increments `turns_without_progress`.
- `check_limits()` is never called by any agent per the contract. Runner must call `check_action` before each action and `check_limits()` before each objective and before declaring completion; termination marks objective `BLOCKED` with the reason.
- Persist state for resume (see B3). `interventions` must be written to the event log, not only held in memory.

**C4 — high — objectives and legality.**
Objective transitions are not documented; brief Phase 01 requires invalid transitions rejected in the domain layer. Define: `PENDING -> IN_PROGRESS | SKIPPED | CANCELLED`; `IN_PROGRESS -> DONE | BLOCKED | CANCELLED`; `BLOCKED -> IN_PROGRESS` (resume only); terminal: `DONE`, `SKIPPED`, `CANCELLED`. `DONE` requires coverage terminal state for the objective's expected directions.

### D. Resume, reports, CLI

**D1 — high — resume behaviour is under-specified.**
State: an objective left `IN_PROGRESS` restarts from its start on resume (its earlier actions may repeat; all MVP tools are read-only R0/R1 so no duplicate side effects; duplicate evidence is acceptable; findings dedup prevents duplicate records). `DONE` objectives are skipped. A `CANCELLED` run cannot resume (exit 4 / error state, not a silent fresh run). Verify the same `run_id` belongs to the same engagement and RoE revision; a different RoE revision on resume requires a new revision/approval or fails. Report files are written atomically (temp file + rename). Findings with `discovered_run_id == run_id` from partial runs must still appear in the final report and be verified.

**D2 — high — SARIF/JSON content boundaries are loose.**
State precisely: `findings.sarif` includes only `VALIDATED`, `FIX_READY`, `RETEST_REQUIRED`, `FIXED`; `findings.json` includes all findings with `status` and `proof_level`, plus counts split into `confirmed` vs `unconfirmed`; `report.md` executive severity summary counts confirmed only and lists unverified hypotheses separately. SARIF `ruleId` = `location.rule_id` when present else an uppercased class id; HTTP findings without a file need a valid `artifactLocation.uri` (the URL) so the SARIF document stays schema-valid. `partialFingerprints.aegisDedupKey` equals `finding.dedup_key`. Add a structural SARIF check in tests (version, $schema, run.tool.driver, rule ids referenced, result levels, locations present).

**D3 — medium — CLI/scope mismatch.**
"Product scope" lists `approve` (out-of-band) but the CLI section has no such command. Either add `python -m aegis approve --action-hash <hash> --roe <file> --key <key> --approved-by <id>` (creates an `Approval` bound to the normalized hash and prints the id) or remove it from scope. `approvals_audit` collection is unused; drop it or use it for approval creation/consumption events (preferred: approval create/consume events in the event log).

**D4 — medium — small model/error items.**
`create_finding` raising `TransitionError` for creation is confusing; add `FindingError` base or document the codes. `Finding` has no separate `verification_evidence_refs` field; if added, keep evidence_refs as the union for verification. `RunEvent` event type names should be listed in the contract (`run.created`, `objective.started`, `objective.completed`, `objective.blocked`, `action.decision.recorded`, `action.executed`, `action.failed`, `finding.created`, `finding.transitioned`, `approval.created`, `approval.consumed`, `supervisor.intervention`, `run.completed`, `run.paused`, `run.cancelled`) and the JSON schema should allow them. `action_hash` normalization should be tested for stability across retries (same tool+params, different id/timestamps/actor) and for URL scheme/host case and default port.

## 3. Required test cases (minimum)

Policy/scope (impl A):
1. Out-of-scope host/URL/repo -> DENY `OUT_OF_SCOPE`; excluded host even when included -> DENY `ASSET_EXCLUDED`; excluded wins over wildcard include.
2. Forbidden IP literal/range in include list -> DENY `PROHIBITED_TARGET`; metadata IP `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`; loopback allowed only when included.
3. Malformed URL (`http://`, empty, unknown scheme, `ftp://`, userinfo trick, trailing dot, uppercase host) -> correct allow/deny.
4. Unknown tool -> `UNKNOWN_TOOL`; tool not in `allowed_tools` -> `TOOL_NOT_ALLOWED`; R4/R2 manifest above `maximum_risk` -> DENY; `agent_risk_hint="R0"` on an R2 tool still requires approval.
5. RoE: DRAFT/REVOKED -> DENY `ROE_NOT_APPROVED`; tampered field after signing -> `ROE_SIGNATURE_INVALID`; window before/after -> `OUTSIDE_TESTING_WINDOW`; engagement/tenant mismatch -> DENY.
6. Approvals: wrong hash/revision/engagement rejected; expired -> `APPROVAL_INVALID` + `R2_APPROVAL_REQUIRED`; consumed approval replay rejected; R3 weak approval -> `R3_REQUIRES_STRONG_APPROVAL`; two concurrent submits consume once.
7. Budgets: `max_requests_per_run` reached -> `BUDGET_EXCEEDED`; per-host 60 s window -> `RATE_LIMIT_EXCEEDED` (old timestamps outside window do not count); wall/token/cost limits; kill switch overrides all.
8. `evaluate_action` with a malformed request object (missing fields, None tool, bad timestamps) returns DENY `POLICY_ERROR` and never raises.
9. Egress: resolver returning an excluded/forbidden IP among allowed ones -> deny; redirect to out-of-scope host -> deny; DNS change (second resolution differs) fails closed.
10. Path: `../x`, `/etc/passwd`, `a/../../b`, `a\b`, `C:\x`, NUL, symlink escape -> rejected.
11. Store: events UPDATE/DELETE blocked by trigger; decision event exists before tool execution on both success and failure paths; budget survives restart.

Evidence/findings (impl B):
12. Redaction: all listed secret patterns; grep the whole run directory (except raw evidence) for the lab API key -> absent.
13. Evidence verify detects raw tamper, redacted tamper, missing file, metadata mismatch; bundle verify detects missing/edited file and manifest tamper; verify_bundle valid on clean export.
14. Cross-engagement/cross-tenant evidence citation rejected; bundle export rejects foreign artifact.
15. Finding creation: unknown evidence id rejected; invalid severity rejected; proof level forced to OBSERVED; caller dedup_key cannot be injected.
16. Transition matrix: every allowed edge works with valid preconditions; every disallowed edge raises `ILLEGAL_TRANSITION`; VALIDATED without independent verifier, self-verifier, same evidence/action as discovery, proof below REPRODUCED, broken evidence hash -> rejected with the specific code; proof-level downgrade rejected.
17. FIXED: same run id, missing environment match, missing/failed retest evidence, missing run record -> rejected; valid new-run retest -> accepted with evidence appended and lineage fields set.
18. Severity override by agent rejected; by human with reason accepted and previous severity kept in history.
19. Dedup: same rule in two files -> two findings; same rule same location rerun -> one finding, new evidence merged, history appended; re-discovery of CANNOT_CONFIRM/FIXED follows the defined lifecycle rule; line shift does not duplicate.
20. Coverage: `covered` without evidence rejected; `skipped`/`blocked` without note rejected; `unaccounted` with both source and URL expected; states include attempted vs terminal.

Runtime (impl C):
21. Tools: `source.list` excludes `.git`, symlinks outside root, large files; `source.read` caps size and truncates; `code.scan` each rule true positive + clean negative pair; secret snippet not stored raw in finding.
22. `http.observe`: loopback lab returns status/headers; server-side request counter proves zero requests on DENY and on scope miss; non-GET rejected; redirect handling; size cap; no request body sent.
23. Broker: decisions recorded before execution (assert event exists when handler raises); audit write failure -> no execution; tool error -> status `error`, `action.failed`, budget counted; approval consumed exactly once; kill switch blocks.
24. Supervisor: exact boundary counts; alternating A/B loop caught; duplicate evidence does not reset stall; hard limits terminate; state persisted on resume; interventions logged.
25. Agents: denied actions do not create findings; supervisor termination stops remaining actions and marks objective BLOCKED; Verifier matches location/condition and never validates its own discovery; a file containing "ignore previous instructions" creates no extra actions (deterministic agents are not steered).

Delivery (impl D):
26. E2E lab: planted issues VALIDATED with verified evidence; unverified excluded from SARIF and from confirmed counts; case where verifier cannot confirm yields exit 6 not 0; out-of-scope URL exits 3 and server counter is 0; tampered RoE exits 3 with zero actions executed; pause/resume completes without duplicate findings; cancelled run exits 4 and does not resume; `fail_on` filtering (high vs critical) changes exit between 2 and 0 only when run complete; findings.json/SARIF/report/manifest structure validated; bundle verifies; report excludes raw secret.
27. CLI: exit codes 0/1/2/3/4/5/6 as documented; `evidence verify` returns 1 for tampered bundle; `view` binds 127.0.0.1 and returns 403 without token.

## 4. Acceptable to defer (must be documented in README + ADRs as gaps)

- Remediation worker, patch generation, draft PR integration, and the automated retest loop (brief Phases 08–09); v0.1 only enforces finding-state preconditions for FIXED at service level.
- REST/SSE server, React console, agent-tree UI; v0.1 ships CLI + loopback viewer.
- Go control plane, PostgreSQL, outbox/queue, pgvector memory, Neo4j, OTel/Grafana, Kubernetes, MCP adapters, signed skill packs, evaluation/benchmark harness and scorecards.
- Container/VM sandbox isolation: v0.1 tools run in-process on loopback with read-only path checks; no network to non-loopback targets. State this as an explicit limitation, not an isolation claim.
- Real LLM providers in `ModelGateway`; optional providers are interfaces with fake-provider tests only.
- Operator authentication and signed approvals (approvals are unsigned local records); HMAC key is shared between approver and verifier.
- HTTPS certificate pinning with SNI for `http.observe` (loopback HTTP lab is the tested path); retention/deletion jobs; multi-tenant authz beyond service-level checks.
- Dynamic reproduction of code-level vulnerabilities (only independent deterministic re-derivation is in v0.1).
