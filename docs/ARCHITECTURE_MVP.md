# AEGIS v0.1 MVP — module contract

> **Binding addendum:** read `docs/ARCHITECTURE_MVP_ADDENDUM.md` too. It resolves the round-0 reviewer findings and overrides this file where they differ (signed approvals, exit codes, finding-verification preconditions, redirect/DNS pinning, path containment, persistence on resume, docs/UX requirements).

This file is the contract that all implementer agents code against. `aegis/models.py` defines the shared data types. Do not change `aegis/models.py` without telling the orchestrator. Python 3.12, standard library only.

Source of requirements: `roadmap-app/src/data.ts` and `roadmap-app/src/utils/brief.ts` (the AEGIS brief). The brief proposes a Go control plane and PostgreSQL. v0.1 uses a Python modular monolith and SQLite because the Go toolchain is absent here. Record this as an ADR and keep the module boundaries of the brief so a later port is possible.

## Product scope of v0.1 (single-agent vertical slice, brief phases 00–05)

One authorized run against a local lab:

1. Signed RoE (HMAC-SHA256 with an operator key) defines scope, window, tools, max risk, budgets.
2. Every action goes through one deterministic admission gate: `ALLOW` / `REQUIRE_APPROVAL` / `DENY` with stable reason codes. Fail closed.
3. Tools are R0/R1 only: `source.list`, `source.read`, `code.scan` (R0, local read) and `http.observe` (R1, passive HTTP through a scoped egress guard).
4. Evidence is content-addressed, redacted for model use, verified by hash, and exportable as an offline-verifiable bundle.
5. Findings start DRAFT, need an independent Verifier and hash-valid evidence before VALIDATED. FIXED needs a fresh retest run.
6. Fresh-context deterministic specialists: Recon, Code Auditor, Web Tester, Verifier. A supervisor detects loops and enforces hard budgets. An optional model gateway is present, but no built-in agent needs an LLM.
7. Outputs: `governance` records in SQLite, `run-manifest.json`, `findings.json`, `findings.sarif` (SARIF 2.1.0), `report.md`, `evidence-bundle/`.
8. CLI: `run`, `scope validate`, `scope approve`, `evidence verify`, `approve` (out-of-band), `view` (loopback viewer).

## Frozen interfaces

### `aegis/roe.py` (impl A)

- `generate_key() -> bytes` (32 random bytes)
- `load_key(path) -> bytes`, `save_key(path, key: bytes) -> None` (file mode 0600)
- `canonical_roe_body(roe: RoE) -> dict` — `roe.to_dict()` without `approval.signature`
- `roe_hash(roe: RoE) -> str` — `"sha256:" + sha256(canonical_json(canonical_roe_body(roe)))`
- `sign_roe(roe: RoE, key: bytes) -> RoE` — sets `signature = "hmac-sha256:" + hex`, over `roe_hash` string
- `verify_roe(roe: RoE, key: bytes) -> bool` — constant-time compare; False on missing/bad signature or invalid key
- `approve_roe(roe: RoE, key: bytes, approved_by: str, now: str | None = None) -> RoE` — status `APPROVED`, `approved_at`, signature
- `revoke_roe(roe: RoE, key: bytes, revoked_by: str, now: str | None = None) -> RoE` — status `REVOKED`, `revoked_by`, `revoked_at`, re-sign
- `revise_roe(roe: RoE, **changes) -> RoE` — new object, `revision + 1`, status `DRAFT`, signature cleared
- All functions return new objects or raise `ValueError` on invalid input; never mutate arguments.

### `aegis/scope.py` (impl A)

- `ScopeMatcher(include: list[str], exclude: list[str])` with `check(target: str) -> ScopeResult`
- Target forms: `repo:<name>` (exact or `repo:org/*` prefix wildcard), hostname/IP (`127.0.0.1`, `app.test.internal`), URL (`http://host:port/path`), wildcard hosts `*.example.com` (subdomains, not apex). Include/exclude may also hold CIDRs (`10.0.0.0/8`).
- Exclusions win. Invalid/malformed URL or empty target -> `MALFORMED_TARGET`, allowed False.
- `extract_host(url: str) -> str | None`
- `is_forbidden_ip(ip: str) -> bool` — metadata/link-local/unspecified/multicast: `169.254.0.0/16` (incl. `169.254.169.254`), `100.100.100.200`, `fd00:ec2::254`, `0.0.0.0`, `::`, multicast. Loopback `127.0.0.0/8` and `::1` are NOT forbidden by themselves (lab use; must still match scope).
- `validate_relative_path(path: str) -> bool` — no absolute path, no `..` segment, no NUL, non-empty.

### `aegis/egress.py` (impl A)

- `class EgressError(Exception)` with `.code`
- `EgressGuard(scope: ScopeMatcher, resolver=None, now_fn=None)`; `resolver(host, port) -> list[str]` defaults to `socket.getaddrinfo`.
- `check_url(url: str) -> EgressDecision` — scheme http/https only; host in scope; resolve; deny forbidden IPs (`PROHIBITED_TARGET`); deny excluded resolved IPs; if include has CIDR, resolved IP must be inside an included CIDR; `pinned_ip` = first allowed IP. Reason codes: `OUT_OF_SCOPE`, `ASSET_EXCLUDED`, `MALFORMED_TARGET`, `PROHIBITED_TARGET`, `RESOLVED_IP_EXCLUDED`, `UNRESOLVED_HOST`.
- `check_redirect(from_url: str, to_url: str) -> EgressDecision` — re-check target at redirect time (same rules).

### `aegis/policy.py` (impl A)

- `REASON_CODES: dict[str, str]` catalog (code -> human description). Must include: `KILL_SWITCH_ACTIVE`, `ROE_NOT_APPROVED`, `ROE_SIGNATURE_INVALID`, `MALFORMED_ACTION`, `UNKNOWN_TOOL`, `TOOL_NOT_ALLOWED`, `PROHIBITED_RISK_TIER`, `RISK_EXCEEDS_ROE`, `OUTSIDE_TESTING_WINDOW`, `OUT_OF_SCOPE`, `ASSET_EXCLUDED`, `AMBIGUOUS_TARGET`, `MALFORMED_TARGET`, `PROHIBITED_TARGET`, `RATE_LIMIT_EXCEEDED`, `BUDGET_EXCEEDED`, `R2_APPROVAL_REQUIRED`, `R3_APPROVAL_REQUIRED`, `R3_REQUIRES_STRONG_APPROVAL`, `APPROVAL_INVALID`, `POLICY_ERROR`, and allow codes `R0_ALLOWED`, `R1_ALLOWED`, `APPROVAL_PRESENT`.
- `normalize_action(action: Action) -> dict` — plain JSON structure: `{"tool": name, "parameters": normalized}`. Normalize: lowercase URL scheme/host, drop default port, strip fragment, lowercase host in `host` fields; parameters copied with sorted keys. No time/ID/actor fields (so the hash is stable across retries).
- `action_hash(action: Action) -> str` — `"sha256:" + sha256_hex(canonical_json(normalize_action(action)))`.
- `evaluate_action(request: PolicyRequest) -> PolicyDecision` — pure, never raises (any internal error -> DENY `POLICY_ERROR`). `policy_version` in the decision = `request.policy_version`.
- Checks, in order, all failures collected (at least the first stable code is required; returning every applicable code is better):
  1. `kill_switch` -> DENY `KILL_SWITCH_ACTIVE`.
  2. RoE: status must be `APPROVED`, `roe_verified` True, signature present, `starts_at`/`ends_at` parseable and `starts_at < ends_at`. Else DENY `ROE_NOT_APPROVED` (+ `ROE_SIGNATURE_INVALID` when status APPROVED but not verified / bad signature).
  3. Tool manifest None or tool not in registry -> DENY `UNKNOWN_TOOL`.
  4. `action.tool != tool.name` or empty parameters not a dict -> DENY `MALFORMED_ACTION`.
  5. Tool not in `roe.allowed_tools` -> DENY `TOOL_NOT_ALLOWED`.
  6. Risk: tier from trusted manifest (`action.agent_risk_hint` is ignored). Unknown tier or `R4` -> DENY `PROHIBITED_RISK_TIER`; tier above `roe.maximum_risk` -> DENY `RISK_EXCEEDS_ROE`.
  7. Window: `now` outside `[starts_at, ends_at]` -> DENY `OUTSIDE_TESTING_WINDOW`.
  8. Target scope, derived from tool parameters:
     - `source.list`, `source.read`, `code.scan`: `parameters["asset"]` must be present and pass `ScopeMatcher.check` (`OUT_OF_SCOPE`/`ASSET_EXCLUDED`/`MALFORMED_TARGET`); `source.read`/`code.scan` also need `validate_relative_path(parameters["path"])` else `MALFORMED_TARGET`.
     - `http.observe`: `parameters["url"]` must be present and pass `ScopeMatcher.check(url)`; malformed -> `MALFORMED_TARGET`; forbidden host/IP literal -> `PROHIBITED_TARGET`; missing url -> `AMBIGUOUS_TARGET`. Method (default GET) must be GET or HEAD, else `MALFORMED_TARGET`.
     - Other tools: require `parameters.get("asset")` or `parameters.get("url")`; none -> `AMBIGUOUS_TARGET`.
  9. Budget (only when a DENY is not already set for the same request? No: evaluate always): `budget.total_requests >= roe.max_requests_per_run` -> `BUDGET_EXCEEDED`; tokens/wall-time/cost exceeded -> `BUDGET_EXCEEDED`; for `http.observe`, count of host request timestamps within the last 60 s (based on `now`) `>= max_requests_per_host_per_minute` -> `RATE_LIMIT_EXCEEDED`.
  10. Autonomy:
      - R0 -> `R0_ALLOWED`, R1 -> `R1_ALLOWED`.
      - R2 -> `R2_APPROVAL_REQUIRED` unless a matching approval exists: same `engagement_id`, `action_hash`, `roe_revision`, unconsumed, unexpired at `now` -> ALLOW `APPROVAL_PRESENT` with `approval_id`.
      - R3 -> approval must also have `strength == "strong"`; otherwise REQUIRE_APPROVAL with `R3_APPROVAL_REQUIRED` (+ `R3_REQUIRES_STRONG_APPROVAL` when a weak approval matched).
      - Any DENY code short-circuits: decision DENY. Else any unmet approval -> REQUIRE_APPROVAL. Else ALLOW.

### `aegis/store.py` (impl A)

- `Store(path: str | Path)` — SQLite (WAL), tables `documents(collection, obj_id, tenant_id, engagement_id, json, updated_at, PRIMARY KEY(collection, obj_id))` and `events(seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE, engagement_id TEXT, type TEXT, occurred_at TEXT, json TEXT)` with triggers that abort UPDATE/DELETE on `events`.
- `put(collection, obj_id, data: dict, *, tenant_id="", engagement_id="")`, `get(collection, obj_id) -> dict | None`, `delete(collection, obj_id)`, `list(collection, *, tenant_id=None, engagement_id=None, predicate=None) -> list[dict]` (ordered by rowid/insertion), `close()`.
- `append_event(event: RunEvent | dict) -> None`, `events(engagement_id=None, type=None) -> list[dict]`.
- `record_decision(decision: PolicyDecision, *, action: Action, trace_id: str = "") -> None` — stores decision in `decisions` (obj_id = action.id) and appends `action.decision.recorded` event (payload includes decision, reason_codes, action_hash, roe_revision, policy_version, trace_id).
- `load_budget(engagement_id) -> BudgetState`, `save_budget(engagement_id, budget: BudgetState)` (collection `runs`, obj_id `budget:<engagement_id>`).
- Thread-safe enough for one process (guarded by a lock). Supports `:memory:`.

### `aegis/redaction.py` (impl B)

- `redact_text(text: str) -> tuple[str, bool]` — patterns: private key blocks, AWS access keys (`AKIA...`), GitHub (`ghp_`, `gho_`...), Slack (`xox...`), OpenAI-style `sk-...`, JWT (`eyJ...`), `Authorization: Bearer <token>`, URL credentials `scheme://user:pass@host`, and `password|passwd|secret|token|api_key|apikey` assignments in JSON or `key=value` form. Preserve enough structure to still read the output. Returns `(text, changed)`.
- `truncate_text(text: str, max_bytes: int) -> str` — UTF-8 safe, appends `\n[truncated]` marker when cut.

### `aegis/evidence.py` (impl B)

- `class EvidenceError(Exception)`, `class EvidenceIntegrityError(EvidenceError)`.
- `EvidenceStore(root: str | Path, *, max_bytes: int = 5_000_000)`; layout `root/<engagement_id>/raw/<sha256>`, `.../redacted/<sha256>`, `.../meta/<evidence_id>.json`.
- `put(data: bytes, *, kind: str, media_type: str, engagement_id: str, actor: str, tenant_id: str = "default", source: dict | None = None, redact: bool = True) -> EvidenceArtifact` — raises `EvidenceError` when `len(data) > max_bytes`. When `redact` and media type is text-like (`text/*`, `application/json`, `application/x-ndjson`), redacts UTF-8 text; binary is stored as-is with `redacted=False`. Metadata persisted. Never deletes raw.
- `get_raw(artifact: EvidenceArtifact | dict) -> bytes`, `get_redacted(artifact: EvidenceArtifact | dict) -> bytes`, `get_redacted_text(artifact | dict) -> str`.
- `verify(artifact: EvidenceArtifact | dict) -> bool` — both raw and redacted files exist and hashes match metadata.
- `save_artifact(store: Store, artifact: EvidenceArtifact) -> None` — `store.put("evidence", artifact.evidence_id, artifact.to_dict(), ...)`.
- `export_bundle(dest: str | Path, engagement_id: str, artifacts: list[EvidenceArtifact]) -> Path` — copies raw/redacted files to `dest/artifacts/raw/<sha>`, `dest/artifacts/redacted/<sha>`, writes `dest/manifest.json` (`schema_version`, `engagement_id`, `created_at`, `artifacts`: list of artifact dicts, `files`: `{relative_path: sha256}`). Raises `EvidenceError` on missing file/hash mismatch.
- `EvidenceStore.verify_bundle(bundle_dir: str | Path) -> dict` — offline check: every listed file present with matching hash, every artifact has `evidence_id`, `sha256`, `redacted_sha256`, raw file exists; returns `{"valid": bool, "errors": list[str], "checked": int}`.

### `aegis/findings.py` (impl B)

- `class TransitionError(Exception)` with `.code` and `.message`.
- `ALLOWED_TRANSITIONS` per brief: DRAFT -> TRIAGE | FALSE_POSITIVE; TRIAGE -> VALIDATED | FALSE_POSITIVE | ACCEPTED_RISK | CANNOT_CONFIRM; VALIDATED -> FIX_READY | RETEST_REQUIRED | FALSE_POSITIVE | ACCEPTED_RISK | CANNOT_CONFIRM; FIX_READY -> RETEST_REQUIRED; RETEST_REQUIRED -> FIXED | VALIDATED | CANNOT_CONFIRM; CANNOT_CONFIRM -> TRIAGE; FIXED, FALSE_POSITIVE, ACCEPTED_RISK terminal.
- `FindingService(store: Store, evidence_store: EvidenceStore)`
  - `create_finding(*, engagement_id, tenant_id="default", title, severity, vulnerability_class, asset, description, evidence_refs, created_by, location=None, remediation="", proof_level=ProofLevel.OBSERVED.value, discovered_run_id=None, dedup_key=None) -> tuple[Finding, bool]` — evidence ids must exist in `store` collection `evidence` else raise `TransitionError("EVIDENCE_NOT_FOUND")`. Severity must be a valid `FindingSeverity`. `dedup_key` defaults to sha256 of `asset|vulnerability_class|rule_id|file|normalized_sink` from `location` (not title). Dedup returns existing finding + False, and merges new evidence refs. New finding starts DRAFT in history. Saved to `store` collection `findings` (obj_id = finding_id).
  - `get(finding_id) -> Finding`, `list(engagement_id) -> list[Finding]`.
  - `transition(finding_id, to_status, *, actor, reason="", proof_level=None, independent_verifier=False, retest_run_id=None, environment_matches=None, retest_evidence_refs=None, severity_override=None) -> Finding`
    - Illegal transition -> `TransitionError("ILLEGAL_TRANSITION")`.
    - To VALIDATED: proof level (after optional upgrade) >= REPRODUCED, `independent_verifier=True`, `actor != finding.created_by`, and all evidence refs present + hash-valid in the EvidenceStore (any broken ref -> `EVIDENCE_INVALID`). Sets `validated_by`, history.
    - To FIXED: only from RETEST_REQUIRED; `retest_run_id` required and must differ from `discovered_run_id`; `environment_matches is True`; retest evidence refs valid and at least one; appends them to `evidence_refs`. Else `RETEST_REQUIRED_MISSING` / `ENVIRONMENT_MISMATCH` / `EVIDENCE_INVALID`.
    - `severity_override` requires non-empty `reason`; recorded in history.
    - Every transition appends history entry `{"from","to","actor","at","reason","proof_level"}` and persists.

### `aegis/coverage.py` (impl B)

- `class CoverageLedger(store: Store)`
  - `record(engagement_id, asset, direction, state, *, actor, note="", evidence_refs=None, tenant_id="default") -> dict` — valid states: `covered`, `blocked`, `skipped`, `attempted`, `untested`. Stored in collection `coverage`, obj_id `f"{engagement_id}:{asset}:{direction}"`.
  - `entries(engagement_id) -> list[dict]`, `summary(engagement_id) -> dict` (`{asset: {direction: state}}`), `unaccounted(engagement_id, expected: dict[str, list[str]]) -> list[dict]` — every expected (asset, direction) without terminal state (`covered`/`blocked`/`skipped`).

### `aegis/supervisor.py` (impl C)

- `action_fingerprint(action: Action) -> str` — sha256 of normalized action (reuse `policy.normalize_action`).
- `Supervisor(*, max_identical_actions=3, max_actions=100, max_turns_without_progress=4, max_tokens=250000, max_wall_seconds=3600, max_cost_usd=5.0, now_fn=None)`
  - `check_action(action: Action) -> SupervisionDecision` — counts total actions and consecutive identical fingerprints; > limits -> terminate True with reason `LOOP_DETECTED` (1st repeat beyond limit: intervention "duplicate action detected"; at limit: terminate) or `ACTION_BUDGET_EXCEEDED`.
  - `record_progress(evidence_id: str | None) -> None` — new evidence resets the progress counter; `turns_without_progress` beyond limit -> next `check_action` or `check_stall()` terminates `STALL_DETECTED`.
  - `record_tokens(n: int)`, `record_cost(usd: float)`, `check_limits() -> SupervisionDecision` (tokens/cost/wall time -> `TOKEN_BUDGET_EXCEEDED`, `COST_BUDGET_EXCEEDED`, `WALL_TIME_EXCEEDED`).
  - `interventions: list[dict]` records every intervention/termination.

### `aegis/gateway.py` (impl C)

- `class ProviderUnavailable(Exception)`
- `Provider` protocol: `name: str`, `complete(messages: list[dict], *, max_tokens: int) -> str`.
- `ModelGateway(tier_map: dict[str, list[str]] | None = None, providers: dict[str, Provider] | None = None, *, max_failures: int = 2)` — tiers HIGH/MID/LOW map to ordered provider names; `complete(tier, messages, max_tokens=1024) -> str` tries providers in order, skips open circuit breakers, records usage `{"tokens_estimated", "attempts", "provider"}`, raises `ProviderUnavailable` when none work. No real network provider is required.
- Built-in agents never call the gateway. Gateway is optional for future LLM specialists.

### `aegis/tools.py` (impl C)

- `class ToolError(Exception)` with `.code`.
- `@dataclass ToolContext`: `roe: RoE`, `engagement_id: str`, `asset_roots: dict[str, str]`, `evidence_store: EvidenceStore`, `egress: EgressGuard`.
- `ToolRegistry` with `register(manifest: ToolManifest, handler)`, `get(name) -> ToolManifest | None`, `manifests() -> list[ToolManifest]`, `execute(name, context: ToolContext, parameters: dict) -> dict`.
- `default_registry() -> ToolRegistry` registers:
  - `source.list` (R0, v1.0, permissions `["fs.read"]`), params `{"asset": str}`, returns `{"asset","files": [relative paths, sorted, capped at 200], "truncated": bool}`. Root comes from `context.asset_roots[asset]` (missing root -> `ToolError("ASSET_ROOT_UNKNOWN")`). Excludes `.git`, `node_modules`, `__pycache__`, venv dirs, files > 1 MB.
  - `source.read` (R0), params `{"asset": str, "path": str, "max_bytes": int optional <= 262144}`, returns `{"asset","path","content","bytes","truncated"}`. Rejects path escape (`MALFORMED_PATH`).
  - `code.scan` (R0), params `{"asset": str, "path": str}`, deterministic static rules over the file (python/js/ts/go/ruby/java/php/config/template text), returns `{"asset","path","findings":[{rule_id,title,severity,vulnerability_class,line,snippet,description,remediation,proof_level}]}`. Rule set (minimum): `AEGIS-CMD-001` eval/exec of input (python `eval(`/`exec(`), `AEGIS-SQL-001` SQL built by string formatting/concat in execute/query call, `AEGIS-SECRET-001` hardcoded secret/password literal, `AEGIS-DEBUG-001` debug mode enabled (`debug=True`, `FLASK_DEBUG=1`), `AEGIS-SHELL-001` `shell=True` or `os.system` with formatted command, `AEGIS-PATH-001` path built from request/input into `open`/`send_file`, `AEGIS-XSS-001` unescaped user input in HTML template (`|safe`, `innerHTML`, `render_template_string` with user data), `AEGIS-TLS-001` `verify=False`, `AEGIS-PICKLE-001` unsafe deserialization (`pickle.loads`, `yaml.load(` without SafeLoader). Each rule needs a true-positive fixture and clean-code negative tests.
  - `http.observe` (R1, v1.0, permissions `["net.egress"]`), params `{"url","method":"GET"|"HEAD" optional,"max_bytes": int optional <= 65536}`, returns `{"url","final_url","status","headers":{},"body_text","bytes","resolved_ip"}`. Uses `context.egress.check_url`; on redirects (max 3) re-checks with `check_redirect`; connects to the pinned IP (Host header preserved); timeout 10 s; refuses non-GET/HEAD. No request bodies.

### `aegis/broker.py` (impl C)

- `class ActionBroker(*, store: Store, evidence_store: EvidenceStore, roe: RoE, roe_verified: bool, registry: ToolRegistry, asset_roots: dict[str, str] | None = None, budget: BudgetState | None = None, kill_switch: bool = False, now_fn=None)`
- `create_approval(action: Action, *, approved_by: str, strength: str = "standard", expires_in_seconds: int = 900) -> Approval` — binds to `action_hash(action)` and `roe.revision`, persists in `approvals`.
- `set_kill_switch(active: bool)`.
- `execute(action: Action, *, trace_id: str = "") -> ExecutionResult`:
  1. Resolve manifest, build `PolicyRequest`, `evaluate_action`.
  2. `store.record_decision(...)` **before** any tool execution.
  3. DENY -> status `denied`. REQUIRE_APPROVAL -> `pending_approval`.
  4. ALLOW -> if an approval matched, mark `consumed_at` and persist; update budget (total requests, host timestamps for `http.observe`); run handler; on `ToolError`/exception -> status `error` with code; on success store output as evidence (`kind="tool_output"`, `media_type="application/json"`, `actor=action.actor`, source `{"action_id","tool","parameters"}`, tenant from action), `save_artifact`, append `action.executed` event, status `executed`.
  5. Never raise to the caller for policy or tool errors. Append `action.failed` on errors.
- `store` collections: actions saved under `actions`, approvals under `approvals`.

### `aegis/agents.py` (impl C)

- `AgentContext` dataclass: `broker`, `findings: FindingService`, `coverage: CoverageLedger`, `store`, `evidence_store`, `supervisor: Supervisor`, `engagement_id`, `tenant_id`, `objective_id`, `intent_id`, `run_id`, `actor`, `source_asset: str | None`, `target_url: str | None`, `max_files: int = 50`, `max_http_findings: int = 20`.
- Each agent exposes `run(ctx: AgentContext) -> dict` returning `{"actions": [ExecutionResult...], "observations": [...], "findings": [finding_id...], "denied": [...], "terminated": bool}`. Each agent builds `Action` objects with `new_id("act")`, records `actions`/`observations` in the store, checks `ctx.supervisor.check_action` before each action (terminate -> stop and return), records progress when new evidence arrives.
- `ReconAgent`: `source.list` on `source_asset` (if set) then `http.observe` on `target_url` (if set). Saves observations `recon.source_files` and `recon.http_root`. Records coverage `source_review`/`passive_http` as `attempted`.
- `CodeAuditorAgent`: reads file list from the Recon observation; runs `code.scan` on at most `max_files` code-like files; for each rule hit creates a finding via `ctx.findings.create_finding` with the tool evidence id, `location={"file","line","rule_id"}`, `proof_level=OBSERVED`, `created_by=ctx.actor`, `discovered_run_id=ctx.run_id`, `dedup_key=None`. Coverage `source_review` -> `covered` when files scanned, `skipped` with note when no source asset.
- `WebTesterAgent`: reads the latest `http.observe` output for the root URL (from the stored evidence or observation) and creates findings for: missing security headers (`content-security-policy`, `x-content-type-options`, `x-frame-options`, `strict-transport-security` when https), `server`/`x-powered-by` banner disclosure, cookies without `HttpOnly`/`Secure`. Severity low/medium/info. Evidence ref = the http tool evidence id. Coverage `passive_http` -> `covered`, or `skipped` when no target URL.
- `VerifierAgent`: fresh context. Lists findings for engagement with status DRAFT. For each: moves DRAFT -> TRIAGE (actor `agent:verifier`), then re-checks independently: for file-located findings re-run `code.scan` on the file (new action, R0) and confirm the same `rule_id` is still reported; for HTTP findings re-run `http.observe` on the target URL and confirm the header/cookie condition. On confirmation: `proof_level=REPRODUCED`, **different** action id and evidence from the original, `independent_verifier=True`, then TRIAGE -> VALIDATED. On failure: TRIAGE -> CANNOT_CONFIRM with reason. Never promotes its own discovery: if `finding.created_by == ctx.actor`, skip with reason. Returns counts.

### `aegis/report.py` (impl D)

- `build_sarif(store, engagement_id, run_id) -> dict` — SARIF 2.1.0 with `$schema`, `version`, one run, tool `aegis` version, rules per `vulnerability_class`/`rule_id`, results with `ruleId`, `level` (critical/high -> error, medium -> warning, low/info -> note), `message.text`, `locations[0].physicalLocation.artifactLocation.uri` + `region.startLine`, `partialFingerprints.aegisDedupKey`. Only VALIDATED and post-validation statuses are included (DRAFT/CANNOT_CONFIRM excluded).
- `build_findings_json(...)` — `{"schema_version","engagement_id","run_id","generated_at","counts":{status: n}, "findings":[Finding dicts]}`.
- `build_report_md(...)` — title, run metadata, scope summary, coverage table, severity summary, per-finding sections (title, severity, status, proof level, asset/location, description, evidence ids, remediation), denied/pending actions summary, and a limitations section that says unverified hypotheses are excluded. No model claims.
- `verify_evidence_bundle(bundle_dir) -> dict` delegates to `EvidenceStore.verify_bundle`.

### `aegis/runner.py` (impl D)

- `RunOptions` / `run_scan(*, roe: RoE, signing_key: bytes, store_path, out_dir, source_asset=None, source_root=None, target_url=None, engagement_name="lab-engagement", tenant_id="default", run_id=None, fail_on="high", control: RunControl | None = None, run_id_override?) -> RunResult`. Exact signature in code, must be documented in README.
- Steps: validate RoE (verify + APPROVED + window covers now) else `RunResult(status="denied", exit_code=EXIT_POLICY)`; build `ScopeMatcher`; **pre-flight**: if `source_asset` is set it must be in scope; if `target_url` is set its URL must pass `EgressGuard.check_url` -> else exit `EXIT_POLICY` (zero target traffic); create engagement + asset rows + run row; build objectives (recon, code_audit, web_test, verify, report) persisted; run agents in order; on `control.cancelled` -> status cancelled, exit 4; on pause -> persist PAUSED and return status paused; after verifier, collect findings, write outputs to `out_dir` (reports, `run-manifest.json`, `evidence-bundle/`), compute exit code: confirmed findings with severity >= `fail_on` among VALIDATED/FIX_READY/RETEST_REQUIRED/FIXED -> `EXIT_FINDINGS`, else `EXIT_CLEAN`. Errors -> `EXIT_INFRA`.
- Resume: calling `run_scan` again with same `run_id` and `store_path` skips objectives whose status is DONE, keeps budget/findings. Cancelled runs do not resume.
- `RunControl` with `pause()`, `resume()`, `cancel()` and `check() -> "run"|"pause"|"cancel"`.
- Coverage: after run, `coverage.unaccounted` must be empty for expected `{source_asset or target: directions}`. Directions: `source_review` (for source assets) and `passive_http` (for URL hosts).
- `run-manifest.json`: `schema_version`, `run_id`, `engagement_id`, `roe_revision`, `roe_hash`, `status`, `exit_code`, `started_at`, `finished_at`, `versions` (`aegis`, `python`), `parameters` (source_asset, target_url, fail_on, tool manifests with versions), `budgets`, `counts`, `denied_actions`, `pending_approvals`, `limitations`.

### `aegis/cli.py` + `aegis/__main__.py` (impl D)

- `python -m aegis run --roe <roe.json> --key <keyfile> --out <dir> [--store <db>] [--source-asset repo:local/vulnlab --source-root <dir>] [--url <url>] [--fail-on high]` — prints JSON summary; exit code from the run.
- `python -m aegis scope validate --roe <roe.json> --key <keyfile>` — verifies signature/status/window, prints JSON, exit 0/3/5.
- `python -m aegis scope approve --roe-in <draft.json> --roe-out <approved.json> --key <keyfile> --approved-by <id>` — status APPROVED + signature.
- `python -m aegis scope revoke ... --revoked-by <id>`.
- `python -m aegis evidence verify --bundle <dir>` — exit 0 valid, 1 invalid.
- `python -m aegis view --run-dir <dir> [--port 8765]` — loopback (`127.0.0.1`) only, random token in URL printed at start, serves HTML summary of the run (manifest, findings, report); rejects requests without the token with 403.
- Invalid input -> exit 5. JSON output on stdout for machine use; human text to stderr is optional.

### `labs/vulnerable_app/app.py` (impl D)

Intentionally vulnerable stdlib-only HTTP app for the lab (never deploy): `/` HTML page with reflected `q` parameter into the page unescaped, `/search` endpoint that builds a SQL string with the `q` parameter, `/debug` returns env/config including a hardcoded `API_KEY = "sk-lab-not-a-real-key-0123456789"`, and responses omit security headers. Run with `python labs/vulnerable_app/app.py --port 8080`. Add `labs/vulnerable_app/README.md` stating it is deliberately insecure, loopback only.

### Other files (impl D)

- `schemas/roe.schema.json`, `schemas/event.schema.json`, `schemas/finding.schema.json`, `schemas/run-manifest.schema.json` (JSON Schema draft 2020-12), and `tests/test_e2e.py` (start the lab app on an ephemeral loopback port, approve a RoE, `run_scan`, assert planted findings are VALIDATED with verified evidence, report/SARIF exist and validate structurally, bundle verifies, out-of-scope run exits 3 with zero requests, resume does not duplicate findings).
- `README.md` at repo root: what AEGIS/Cerebrus is, honest scope (what works, what is deferred), quickstart commands, exit codes, architecture link, license.

### Docs (impl E)

`docs/PRODUCT_CHARTER.md`, `docs/THREAT_MODEL.md`, `docs/LICENSE_DECISION.md`, `docs/pinned-sources.lock`, `docs/adr/0001-...` to `0008-...` (Python modular monolith v0.1; canonical taxonomy; signed RoE + deterministic gate; SQLite + JSON documents vs Postgres; evidence-bounded verification; deterministic reference agents + optional model gateway; clean-room ARTEX semantics; loopback viewer / CI contracts), `AGENTS.md` (how agents must work in this repo: policy before tools, evidence before severity, no network to real targets in tests), `docs/review-process.md`.

## Tests (unittest only, no pytest)

`python3 -m unittest discover -s tests -t . -v` from repo root. Each impl writes its own test files; no shared test file edits across implementers. Tests must not touch the internet: use loopback servers, fake resolvers, temp dirs.

## Rules for every implementer

- Only edit the files you own. Never edit `aegis/models.py` or `docs/ARCHITECTURE_MVP.md`.
- Stdlib only. No new dependencies. Python 3.12.
- Fail closed. Never fabricate results. If something is not available, return an honest error or "unavailable" state.
- Keep functions small and docstrings short. No secrets in logs or evidence.
- Run your own tests before you report. Report: files, commands run, pass/fail counts, known gaps.
