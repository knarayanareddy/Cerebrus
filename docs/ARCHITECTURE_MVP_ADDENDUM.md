# AEGIS v0.1 — contract addendum (round 0 reviewer resolutions)

This addendum is binding and overrides `docs/ARCHITECTURE_MVP.md` where they differ. It resolves the round-0 review findings in `docs/reviews/round-0-security.md`, `round-0-assurance.md`, and `round-0-product.md`. All implementers must read this file together with the main contract and `aegis/models.py`.

## 0. Global rules added

- Approvals are signed with the operator key (see §2). Never trust an unsigned approval row.
- Fail closed on audit write failure: if the decision event cannot be written, the tool must not run.
- Persist budget, supervisor state, run records, and coverage so resume cannot reset limits.
- All untrusted text (target HTTP output, source snippets, file paths) is escaped before it reaches Markdown/HTML/JSON. Redact secrets before anything is stored in findings, observations, or reports. Raw evidence only lives in `raw/`.
- Every file under the output directory and store directory is created owner-only (`0o700` dirs, `0o600` files) where the OS allows.

## 1. `aegis/models.py` changes (already applied — do not edit models.py)

- Exit codes: `EXIT_CLEAN=0`, `EXIT_INFRA=1`, `EXIT_FINDINGS=2`, `EXIT_POLICY=3`, `EXIT_CANCELLED=4`, `EXIT_INVALID=5`, `EXIT_INCOMPLETE=6`, `EXIT_PAUSED=7`. Precedence: `1 > 3 > 4 > 7 > 6 > 2 > 0`.
- `Approval` has `key_id`, `signature`, `body_dict()`. `PolicyRequest` has `invalid_approval_count: int = 0`.
- `Finding` has `verification_evidence_refs`, `discovery_environment_digest`, `retest_environment_digest`.
- Constants: `COVERAGE_STATES`, `TERMINAL_COVERAGE_STATES`, `COVERAGE_DIRECTIONS`, `EVENT_TYPES`, `CONFIRMED_STATUSES`.

## 2. RoE, approvals, scope, egress, policy, store (`aegis/roe.py`, `scope.py`, `egress.py`, `policy.py`, `store.py` — impl A)

### roe.py

- Key file: created mode `0600`; `load_key` rejects files with group/other permission bits set (raise `ValueError("KEY_PERMISSIONS_TOO_OPEN")`) and rejects keys shorter than 32 bytes.
- `signature` format is strictly `hmac-sha256:<64 lowercase hex>`; `verify_roe` returns False for any other format, uses `hmac.compare_digest`. `sign_roe` computes the HMAC over the UTF-8 bytes of `roe_hash(roe)`.
- `revise_roe(roe, **changes)`: rejects keys `engagement_id`, `tenant_id`, `schema_version`, `revision`, `status`, `signature`, `approved_by`, `approved_at`, `revoked_by`, `revoked_at` with `ValueError`; increments revision, status `DRAFT`, clears approval fields.
- Approval signing (new functions):
  - `approval_key_id(key: bytes) -> str` = `"hmac-sha256:" + sha256_hex(key)[:8]`
  - `approval_hash(approval: Approval) -> str` = `"sha256:" + sha256_hex(canonical_json(approval.body_dict()))`
  - `sign_approval(approval: Approval, key: bytes) -> Approval` — sets `key_id`, `signature = "hmac-sha256:" + hmac_hex(key, approval_hash(approval))`
  - `verify_approval(approval: Approval, key: bytes) -> bool` — False on missing/short/malformed signature or `key_id` mismatch; constant-time compare.

### scope.py

- `canonical_host(host: str) -> str | None`: lowercase, strip exactly one trailing dot, reject empty, whitespace/control chars, backslashes, non-ASCII (IDN), percent-encoded zone (`%`). Canonical IP literals become compressed lowercase forms (`ipaddress.ip_address(...).compressed`, IPv4-mapped IPv6 unmapped to IPv4). Hosts that look numeric (every label digits / `0x` hex / leading-zero octal, e.g. `2130706433`, `0x7f.1`, `127.1`, `0177.0.0.1`) but are not canonical IP literals -> return `None` (treated as `MALFORMED_TARGET`).
- URL parsing is done in `parse_url(url) -> ParsedURL | None` (dataclass in scope.py: `url, scheme, host, port, path, query`) with these rules: scheme http/https only; reject userinfo (`user@host`), reject backslash, whitespace/control chars, empty host, fragment stripped; default port filled (80/443) and dropped from the canonical URL for the hash; path defaults to `/`; query order and case preserved. Canonical URL string = `scheme://host[:non-default port]path[?query]`.
- `ScopeMatcher.check(target)`:
  - Target kinds: URL (`http://...`), `repo:<name>`, hostname/IP literal, anything else -> `MALFORMED_TARGET`.
  - Host targets: canonicalize; excluded patterns win. Include patterns: exact host, `*.suffix` (subdomains of any depth, never the apex, never `evil-example.com`), CIDR (literal IP inside CIDR), exact canonical IP. Exclusions may be any of these too. Empty include list denies all (`OUT_OF_SCOPE`).
  - Repo targets: exact match or `repo:org/*` prefix wildcard; exclusions win.
  - Returns `ScopeResult` with `reason_code` `OUT_OF_SCOPE`, `ASSET_EXCLUDED`, or `MALFORMED_TARGET`.
- `is_forbidden_ip(ip)`: un-map IPv4-mapped IPv6 and reject: `0.0.0.0`, `::`, `169.254.0.0/16` (incl. `169.254.169.254`), `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`, `224.0.0.0/4` / `ff00::/8` multicast, `255.255.255.255`. Loopback is NOT forbidden here. Never overridable by include lists; a forbidden literal host in a URL is `PROHIBITED_TARGET`.
- `validate_relative_path(path)`: rejects empty, NUL, `\`, absolute paths, Windows drive prefixes (`C:`), any `..` segment, and control characters.

### egress.py

- `check_url(url)`:
  1. Parse with `parse_url`; malformed -> DENY `MALFORMED_TARGET`.
  2. Literal forbidden IP host -> DENY `PROHIBITED_TARGET` (even if included).
  3. Resolve host via `resolver(host, port)` -> list of IP strings. Empty/error -> DENY `UNRESOLVED_HOST`. Canonicalize each resolved IP; un-map IPv4-mapped.
  4. If ANY resolved IP is forbidden -> DENY `PROHIBITED_TARGET`.
  5. If ANY resolved IP matches an excluded pattern (host/CIDR/IP) -> DENY `RESOLVED_IP_EXCLUDED`.
  6. Host scope check via `ScopeMatcher` (host must be allowed; exclusions win) -> `OUT_OF_SCOPE` / `ASSET_EXCLUDED`.
  7. If include list has CIDR patterns, EVERY resolved IP must fall inside at least one included CIDR -> else `RESOLVED_IP_EXCLUDED`.
  8. ALLOW: `pinned_ip` = first resolved IP, `resolved_ips` = all canonical IPs.
- `check_redirect(from_url, to_url)`: resolve `to_url` relative to `from_url` with `urllib.parse.urljoin`; scheme must be http/https else `MALFORMED_TARGET`; apply all `check_url` rules. No Host header carry-over is a tool concern.

### policy.py

- Reason-code catalog also includes: `ENGAGEMENT_MISMATCH`, `TENANT_MISMATCH`, `ROE_INVALID`, `APPROVAL_INVALID`.
- `normalize_action`: parameters deep-copied with sorted keys; for `url` (and `target_url`) use the canonical URL from `parse_url` when parseable (else original string); `method` uppercased; `asset`/`path` strings trimmed; never includes `id`, `actor`, `created_at`, `agent_risk_hint`, `tenant_id`.
- Evaluation order and precedence: collect codes; **any DENY code -> DENY; else any approval gap -> REQUIRE_APPROVAL; else ALLOW.**
  1. malformed request (missing action/tool fields, bad types) -> DENY `POLICY_ERROR` / `MALFORMED_ACTION`.
  2. `kill_switch` -> DENY `KILL_SWITCH_ACTIVE` (cannot be overridden by approval).
  3. RoE: status != `APPROVED` or signature missing -> DENY `ROE_NOT_APPROVED`; status APPROVED but not `roe_verified` -> DENY `ROE_SIGNATURE_INVALID`; window unparseable, `starts_at >= ends_at`, window end-exclusive (`now >= ends_at` is outside), negative/zero request caps, NaN/inf or negative cost, unknown `maximum_risk`, more than 1000 hosts -> DENY `ROE_INVALID`. `starts_at <= now < ends_at` is valid.
  4. `action.engagement_id != roe.engagement_id` -> DENY `ENGAGEMENT_MISMATCH`; `action.tenant_id != roe.tenant_id` -> DENY `TENANT_MISMATCH`.
  5. manifest None -> DENY `UNKNOWN_TOOL`; `action.tool != tool.name` or parameters not a dict -> DENY `MALFORMED_ACTION`.
  6. tool not in `allowed_tools` -> DENY `TOOL_NOT_ALLOWED`.
  7. risk tier from trusted manifest (`agent_risk_hint` ignored): unknown or `R4` -> DENY `PROHIBITED_RISK_TIER`; above `maximum_risk` -> DENY `RISK_EXCEEDS_ROE`.
  8. window: `now` outside -> DENY `OUTSIDE_TESTING_WINDOW`.
  9. scope by tool: `source.list`/`source.read`/`code.scan` need `asset` (checked via `ScopeMatcher.check`) and the latter two need `validate_relative_path(path)`; `http.observe` needs `url` (parse; forbidden literal host -> `PROHIBITED_TARGET`; scope check; method default GET, only GET/HEAD else `MALFORMED_TARGET`); other tools need `asset` or `url` else `AMBIGUOUS_TARGET`.
  10. budget: `total_requests >= max_requests_per_run` -> `BUDGET_EXCEEDED`; tokens/wall/cost -> `BUDGET_EXCEEDED` (add detail with which limit); for `http.observe`, prune timestamps older than 60 s relative to `now`, count for canonical host key (use `ScopeMatcher`/`parse_url` canonical host) `>= max_requests_per_host_per_minute` -> `RATE_LIMIT_EXCEEDED`. Budget checks use `>=` so the limit value is the maximum allowed.
  11. autonomy: R0 -> `R0_ALLOWED`; R1 -> `R1_ALLOWED`; R2/R3: look at `request.approvals` (already signature-verified by the broker) for `engagement_id`, `action_hash`, `roe_revision` matches. An approval that matches engagement+hash but is consumed, expired at `now` (expiry is exclusive: `now >= expires_at` is expired), or from another revision contributes `APPROVAL_INVALID` and does not satisfy the tier. `request.invalid_approval_count > 0` also adds `APPROVAL_INVALID`. If none valid: R2 adds `R2_APPROVAL_REQUIRED`, R3 adds `R3_APPROVAL_REQUIRED` (+ `R3_REQUIRES_STRONG_APPROVAL` when a verified weak approval matched). If a valid approval exists: R2 accepts standard or strong; R3 requires `strength == "strong"` (weak -> `R3_REQUIRES_STRONG_APPROVAL`, REQUIRE_APPROVAL). Valid approval -> ALLOW `APPROVAL_PRESENT` with `approval_id`.
  - `PolicyDecision.detail` includes `actor`, `tool_version`, `target`, `roe_revision`.
  - The broker (not policy) validates the tool's parameter schema; unknown parameter keys must be rejected by the tool handler (`ToolError("MALFORMED_ACTION")`) and the contract requires it.

### store.py

- `documents` rows for collection `decisions` are append-only too: `put` on an existing decision id raises, `delete` on `decisions` raises. `events` UPDATE/DELETE triggers abort.
- `record_decision(decision, *, action, trace_id="")`: inserts into `decisions` (obj_id=action.id) and appends `action.decision.recorded` with payload including `decision`, `reason_codes`, `action_hash`, `roe_revision`, `policy_version`, `trace_id`, `actor` (`action.actor`), `tool`, `tool_version`, `target` summary.
- `load_budget`/`save_budget` as in the main contract (collection `runs`, obj_id `budget:<engagement_id>`).
- Run records are stored in collection `runs`, obj_id = `run_id` (runner owns the shape).

## 3. Redaction, evidence, findings, coverage (`aegis/redaction.py`, `evidence.py`, `findings.py`, `coverage.py` — impl B)

### redaction.py

- Add JSON-escaped patterns: `\"password\": \"...\"`, `\"token\": \"...\"`, `\"api_key\": \"...\"` and escaped-quote variants. Run redaction before truncation. Expose `redact_structure(obj)` helper that recursively redacts strings in dicts/lists.

### evidence.py

- `verify(artifact)`: raw and redacted files must exist and match the artifact record AND the persisted `meta/<evidence_id>.json` copy when it exists (any mismatch or I/O or JSON error -> False).
- `export_bundle(dest, engagement_id, artifacts, *, key: bytes | None = None, roe_hash: str = "", run_id: str = "", tenant_id: str | None = None)`:
  - Rejects any artifact whose `engagement_id` differs (`EvidenceError("CROSS_ENGAGEMENT_EVIDENCE")`) and, when `tenant_id` is given, any tenant mismatch.
  - Manifest: `schema_version`, `engagement_id`, `tenant_id`, `run_id`, `roe_hash`, `created_at`, `artifacts`, `files` (relative paths, no `..`), and when `key` is given `signature = "hmac-sha256:" + hmac_hex(key, canonical_json(manifest_without_signature))`. A text note in manifest: `"note": "Integrity relative to this manifest; authenticity requires a signed manifest and trusted key."`
- `verify_bundle(bundle_dir, *, key: bytes | None = None) -> dict`:
  - Checks: manifest parses; every `files` path is relative without `..`; each listed file exists and matches its hash; every artifact has `evidence_id`, `sha256`, `redacted_sha256`, raw file exists; when `redacted` is True the redacted file must exist and metadata copy (if `meta/<evidence_id>.json` exists in the bundle under `meta/`) must match artifact hashes; artifact tenant/engagement must equal the manifest's when present; when `key` is given, verify signature and report `signature_valid` (True/False); when key is not given `signature_valid` is `None`. Never raises; any error -> `valid=False` with an error string. Return `{"valid", "errors", "checked", "signature_valid"}`.
  - Reviewer rule: if `redacted` is True then `sha256 != redacted_sha256`. (Redaction must change content for text artifacts; for binary `redacted=False`.)

### findings.py

- Exceptions: `class FindingError(Exception)` with `.code`, `.message`; `class TransitionError(FindingError)`.
- `create_finding(...)`:
  - Any `proof_level` other than `OBSERVED` -> `FindingError("INVALID_PROOF_LEVEL")`.
  - Invalid severity -> `FindingError("INVALID_SEVERITY")`.
  - Unknown evidence id -> `FindingError("EVIDENCE_NOT_FOUND")`; evidence in another engagement -> `FindingError("CROSS_ENGAGEMENT_EVIDENCE")`; another tenant -> `FindingError("CROSS_TENANT_EVIDENCE")`.
  - Accepting a caller-supplied `dedup_key` is forbidden (remove the parameter or ignore it and raise `FindingError("CALLER_DEDUP_KEY_FORBIDDEN")` when not None).
  - Trusted dedup key formula: `"sha256:" + sha256_hex(canonical_json([tenant_id, engagement_id, asset, vulnerability_class, rule_id, target_ref, sink_fingerprint, occurrence]))` where `rule_id = location.get("rule_id","")`, `target_ref = location.get("file") or location.get("url") or ""`, `sink_fingerprint = location.get("sink_fingerprint") or location.get("condition") or ""` (normalized: strip, collapse whitespace, lowercase), `occurrence = int(location.get("occurrence", 0))`. `location.line` is stored but NOT in the key (line shifts must not duplicate).
  - Accepts `discovery_environment_digest: str | None = None`, stores it.
  - Dedup lookup is scoped to same engagement + tenant. On match: merge new evidence refs (and verification refs none), append history `{"event":"rediscovered","run_id":discovered_run_id,"actor":created_by,"at":now}`, then lifecycle rule: `CANNOT_CONFIRM -> TRIAGE` (reason `REDISCOVERED`), `FIXED -> RETEST_REQUIRED` (reason `REINTRODUCED`), others keep status. Return `(finding, False)`.
  - New finding: DRAFT, history `[{"event":"created","actor":created_by,"at":now,"run_id":discovered_run_id}]`, append `finding.created` event. Return `(finding, True)` unless `store.append_event` unavailable.
- `transition(finding_id, to_status, *, actor, reason="", run_id=None, proof_level=None, verification_evidence_refs=None, verification_action_id=None, retest_run_id=None, retest_evidence_refs=None, retest_environment_digest=None, severity_override=None) -> Finding`:
  - The old `independent_verifier`, `environment_matches` and `retest_run_id`-only boolean shortcuts are removed.
  - General: illegal edge -> `TransitionError("ILLEGAL_TRANSITION")`; unknown finding -> `TransitionError("FINDING_NOT_FOUND")`.
  - Proof level: may only increase (`PROOF_ORDER`); decrease -> `TransitionError("PROOF_LEVEL_DOWNGRADE")`.
  - Severity override: actor must start with `user:` or `operator:`; else `TransitionError("SEVERITY_OVERRIDE_FORBIDDEN")`; requires non-empty reason; history keeps previous severity.
  - To VALIDATED (from TRIAGE):
    - `run_id` required non-empty (`VALIDATION_RUN_REQUIRED`).
    - effective proof level >= `REPRODUCED` else `PROOF_TOO_WEAK`.
    - `actor != finding.created_by` else `SELF_VERIFICATION_FORBIDDEN`.
    - `verification_evidence_refs` non-empty (`VALIDATION_EVIDENCE_REQUIRED`); every ref exists in store `evidence`, belongs to same engagement (else `CROSS_ENGAGEMENT_EVIDENCE`) and tenant (else `CROSS_TENANT_EVIDENCE`), hash-valid via `EvidenceStore.verify` (else `EVIDENCE_INVALID`); none may be in the discovery evidence set (`finding.evidence_refs` minus earlier verification refs) else `VALIDATION_EVIDENCE_NOT_INDEPENDENT`.
    - each verification artifact's `source.action_id` must be non-empty and differ from every discovery artifact's `source.action_id` (`VALIDATION_ACTION_NOT_INDEPENDENT`); if `verification_action_id` is given it must differ from discovery action ids too.
    - On success: append refs to `evidence_refs` and `verification_evidence_refs`, set `validated_run_id = run_id`, `validated_by = actor`, `proof_level` upgraded.
  - To FIXED (from RETEST_REQUIRED):
    - `retest_run_id` required; run must exist in store collection `runs` with status `COMPLETED`, same engagement_id and tenant_id, and differ from `finding.discovered_run_id` (`RETEST_RUN_MISSING` / `RETEST_RUN_NOT_COMPLETED` / `CROSS_ENGAGEMENT_EVIDENCE` / `RETEST_RUN_SAME_AS_DISCOVERY`).
    - `finding.discovery_environment_digest` must be non-empty; `retest_environment_digest` must be provided and equal to it (`ENVIRONMENT_MISMATCH`), or if omitted derive from the run record's `environment_digest` and compare.
    - `retest_evidence_refs` non-empty, valid, same engagement/tenant, and not already in `evidence_refs` (`RETEST_EVIDENCE_REQUIRED` / `EVIDENCE_INVALID` / `VALIDATION_EVIDENCE_NOT_INDEPENDENT`).
    - effective proof level >= REPRODUCED (`PROOF_TOO_WEAK`).
    - On success: append refs, store `retest_run_id`, `retest_environment_digest`, history.
  - To VALIDATED from RETEST_REQUIRED (still reproducible): `run_id` required, proof-level rule applies; no extra verification evidence required.
  - Every transition appends history `{"from","to","actor","at","reason","proof_level","run_id"}` and persists; appends a `finding.transitioned` event.
- Run record shape used by the FIXED check (written by runner, collection `runs`, obj_id = run_id):
  `{"run_id","engagement_id","tenant_id","status","environment":{"asset","target_url","source_digest","tool_versions"},"environment_digest":"sha256:...","started_at","finished_at","roe_revision","roe_hash"}` where `environment_digest = sha256_prefixed(canonical_json(environment))`.

### coverage.py

- `record(engagement_id, asset, direction, state, *, actor, note="", evidence_refs=None, tenant_id="default")`:
  - Unknown state/direction -> `ValueError`.
  - `covered` requires at least one evidence ref that exists in store collection `evidence`, same engagement and tenant -> else `ValueError("COVERAGE_EVIDENCE_REQUIRED")`.
  - `blocked`/`skipped` require non-empty `note` -> else `ValueError("COVERAGE_NOTE_REQUIRED")`.
  - Keeps `history` list on the entry (append `{"from","to","actor","at","note"}`), so terminal state changes are visible.
- `unaccounted(engagement_id, expected)` — expected is `{asset: [directions]}`; returns entries missing a terminal state. The runner MUST build expected from run inputs: `{source_asset: ["source_review"]}` when source asset set, `{canonical_host_of(target_url): ["passive_http"]}` when URL set (both keys when both set).

## 4. Supervisor, gateway, tools, broker, agents (`aegis/supervisor.py`, `gateway.py`, `tools.py`, `broker.py`, `agents.py` — impl C)

### supervisor.py

- Limits are maxima: at most `max_actions` actions may be allowed; the next `check_action` terminates `ACTION_BUDGET_EXCEEDED`. At most `max_identical_actions` executions of one fingerprint are allowed; the next attempt terminates `LOOP_DETECTED`.
- Duplicate counting is across the whole run (per-fingerprint frequency), not only consecutive; the fingerprint counts every previously seen action. An intervention entry is appended when the 2nd identical attempt is seen, and one when termination happens.
- `record_progress(evidence_digest: str | None)`: only a non-None digest never seen before resets `turns_without_progress`; None or a repeated digest increments it. `check_stall() -> SupervisionDecision` terminates `STALL_DETECTED` when the counter exceeds `max_turns_without_progress`.
- `check_limits()` terminates with `TOKEN_BUDGET_EXCEEDED`, `COST_BUDGET_EXCEEDED`, or `WALL_TIME_EXCEEDED`.
- State: `to_dict()` / `from_dict(data, *, now_fn=None, persist_hook=None)`; optional `persist_hook: Callable[[dict], None]` called after every state change. `interventions` list always included in `to_dict()`.
- Runner persists supervisor state under collection `runs`, obj_id `f"supervisor:{run_id}"` via persist_hook, and logs each intervention as a `supervisor.intervention` event.

### gateway.py

Unchanged from main contract.

### tools.py

- Unknown parameter keys are rejected with `ToolError("MALFORMED_ACTION")` for every tool. Type errors also `MALFORMED_ACTION`.
- File-backed tools resolve the root from `context.asset_roots[asset]` (missing -> `ToolError("ASSET_ROOT_UNKNOWN")`). After joining root and relative path: `resolved = (root / path).resolve()`, require `resolved.is_relative_to(Path(root).resolve())` and that the path itself is not a symlink pointing outside; violation -> `ToolError("MALFORMED_PATH")`. Read at most `max_bytes` (default 262144, hard cap) and set `truncated`.
- `source.list`: walk with `os.walk(followlinks=False)`; skip symlink files and directories; exclude dirs by path-component match (`.git`, `node_modules`, `__pycache__`, `.venv`, `venv`, `.tox`, `dist`, `build`); skip files > 1 MB; cap 200 entries and depth 12; return sorted POSIX relative paths.
- `code.scan`: reads through the same safe reader. Each hit includes `rule_id`, `title`, `severity`, `vulnerability_class`, `line`, `snippet` (redacted via `redact_text` with any hardcoded secret value replaced by `[REDACTED]`), `sink_fingerprint` (normalized matched expression/call text, redacted, used for dedup and verifier matching), `occurrence` (0-based index among hits with the same rule_id + file + sink_fingerprint), `description`, `remediation`, `proof_level` = `"OBSERVED"`. Rules produce no hit on their clean negative fixtures.
- `http.observe`:
  - Exactly GET/HEAD; nothing else (`ToolError("METHOD_NOT_ALLOWED")`); never send a request body. Header list built from scratch: `Host`, `User-Agent: aegis/0.1`, `Accept: */*`; never forward caller headers.
  - Manual redirects with `http.client.HTTPConnection`/`HTTPSConnection` connecting to `egress.pinned_ip` (no second DNS lookup); for HTTP set `Host` to the original host[:port]; for HTTPS use `ssl.create_default_context()` with `check_hostname=True`, `verify_mode=CERT_REQUIRED`, and connect using `server_hostname=host` (wrap socket with `context.wrap_socket(sock, server_hostname=host)` to the pinned IP); TLS failure -> `ToolError("TLS_ERROR")`, no fallback to resolving the hostname.
  - On 301/302/303/307/308 read `Location`, resolve with `urljoin`, call `egress.check_redirect(current, next)`; denied -> `ToolError(decision.reason_code)`; max 3 redirects then `ToolError("TOO_MANY_REDIRECTS")`; non-http(s) location -> `TOOL` error `MALFORMED_TARGET`.
  - `max_bytes` default 65536, hard cap 65536; timeout 10 s; response headers capped at 100 entries / 64 KB total; body decoded UTF-8 with errors replaced.
  - Output: `url` (requested), `final_url`, `status`, `headers`, `body_text`, `bytes`, `resolved_ip`, `redirects` (list of hop URLs). Redact `Set-Cookie` values (keep `name` and flags, replace value with `[REDACTED]`), redact `Authorization`/`Proxy-Authorization`/`Cookie` values, then run `redact_text` on the output strings. Returned `body_text` is truncated to `max_bytes` with `truncated` flag.

### broker.py

- Constructor: `ActionBroker(*, store, evidence_store, roe, signing_key: bytes | None, registry, asset_roots=None, budget=None, kill_switch=False, now_fn=None)`.
  - `self.roe_verified = verify_roe(roe, signing_key) if signing_key else False` (never a caller boolean).
  - Loads `BudgetState` via `store.load_budget(roe.engagement_id)` when `budget` is None; if the stored budget is absent creates one.
- `create_approval(action, *, approved_by, strength="standard", expires_in_seconds=900, now=None) -> Approval`: requires `self.roe_verified` and a signing key (else `RuntimeError("ROE_NOT_VERIFIED")`); builds Approval with `expires_at = now + ttl`, `sign_approval`, saves to store collection `approvals`, appends `approval.created` event. (May raise for programmer misuse; `execute` never raises.)
- `execute(action, *, trace_id="") -> ExecutionResult`:
  - Under a threading lock.
  - Load stored approvals for the engagement; split into verified (pass `verify_approval`) and unverified; `invalid_approval_count` = number of unverified approvals whose `action_hash` equals `action_hash(action)` (or revision mismatch with signature ok).
  - Evaluate policy. Attempt `store.record_decision(...)` inside try/except; on failure return `ExecutionResult(status="error", error="AUDIT_WRITE_FAILED", ...)` and do NOT run the tool.
  - DENY -> `denied`; REQUIRE_APPROVAL -> `pending_approval`.
  - ALLOW: if a matching approval was used, set `consumed_at`, persisting it and appending `approval.consumed`; update budget **before** calling the handler (total_requests += 1, host timestamp for `http.observe` canonical host, append time.time()); save budget after each attempt and after consumption.
  - Run handler; on success: store output as evidence (`kind="tool_output"`, `media_type="application/json"`, `actor=action.actor`, `redact=True`, source `{"action_id","tool","parameters","run_scope"}` sanitized), `save_artifact`, then append `action.executed`, save action row, persist budget. If evidence or executed-event writing fails, still persist budget, attempt `action.failed` with `EVIDENCE_WRITE_FAILED`, return `status="error"`, `error="EVIDENCE_WRITE_FAILED"` (never `executed`).
  - On `ToolError`: error code; other exceptions -> `"TOOL_ERROR"`; append `action.failed` (best effort), save action row, persist budget, return `status="error"`.
- Save the Action row in collection `actions` before evaluation (so `approve` CLI can load it) — best effort inside the same lock.
- `set_kill_switch(active: bool)`; document in docstring that it is in-process only in v0.1.

### agents.py

- Each agent: before every action call `ctx.supervisor.check_action(action)`; if terminate -> append `supervisor.intervention` event, return terminated result with reason. Before starting and before finishing call `ctx.supervisor.check_limits()` and `ctx.supervisor.check_stall()`.
- After an executed action with evidence, call `ctx.supervisor.record_progress(<evidence sha256>)`; on error/deny call `record_progress(None)`.
- Descriptions/snippets/observations are redacted with `redact_text` before saving to store; never store raw secret values in observations or findings. `http.observe` output already redacts cookie/auth values; `code.scan` snippets are redacted.
- `ReconAgent`: observations saved to `observations`; coverage attempts recorded as `attempted` with the evidence ref.
- `CodeAuditorAgent`: only code-like extensions (`.py .js .jsx .ts .tsx .go .rb .java .php .yml .yaml .json .env .ini .cfg .toml .sh .html .jinja .j2 .sql .txt`) and files that exist in the recon file list; limits to `max_files`. Creates findings with location `{"file","line","rule_id","sink_fingerprint","occurrence"}`; findings for each returned rule hit; evidence ref = the `code.scan` tool evidence id; `discovered_run_id=ctx.run_id`; `discovery_environment_digest=ctx.environment_digest` (add `environment_digest: str | None = None` field to AgentContext). Coverage: `covered` with evidence refs when at least one file scanned, `skipped` + note when no source asset/no files.
- `WebTesterAgent`: reads the http tool output from stored evidence (JSON in evidence, `get_redacted_text`); creates findings with location `{"url": final_url_or_target, "condition": "<check id>", "rule_id": "<AEGIS-HDR-...>", "occurrence": 0}`; checks: missing `content-security-policy` (`AEGIS-HDR-001`, medium), missing `x-content-type-options` (`AEGIS-HDR-002`, low), missing `x-frame-options` (`AEGIS-HDR-003`, low, only if no CSP frame-ancestors), missing `strict-transport-security` for https (`AEGIS-HDR-004`, low), `server`/`x-powered-by` disclosure (`AEGIS-HDR-005`, info), cookie without `HttpOnly` (`AEGIS-COOKIE-001`, medium) / without `Secure` on https (`AEGIS-COOKIE-002`, low) — cookie findings location `condition`: `cookie:<name>:httponly` etc. Skip on non-2xx/3xx (>=400) with coverage note.
- `VerifierAgent`: for each DRAFT finding (same engagement/tenant) discovered in this run or earlier: DRAFT -> TRIAGE first. Then independent re-derivation:
  - File finding: new `code.scan` action for `(asset, location.file)`; confirm a returned hit with the same `rule_id`, `file`, and `sink_fingerprint` (redacted compare) and same `occurrence`; on match use the NEW evidence id and new action id, upgrade proof to `REPRODUCED`; call transition with `run_id=ctx.run_id`, `verification_evidence_refs=[new_evidence_id]`, `verification_action_id=new_action_id`.
  - HTTP finding: new `http.observe` on `target_url`; recompute the exact condition (header missing / cookie flag) from the new response; on match use the new evidence id/action id, `REPRODUCED`, transition.
  - No match (or verification action denied/failed/budget terminated) -> transition to `CANNOT_CONFIRM` with reason `NOT_REPRODUCED` or the denial code.
  - Never verify a finding where `finding.created_by == ctx.actor` (skip; `SELF_VERIFICATION_FORBIDDEN` noted).
  - `AgentContext` also carries `environment_digest: str | None = None`.

## 5. Report, runner, CLI, viewer, lab, schemas (`aegis/report.py`, `runner.py`, `cli.py`, `viewer.py`, `labs/`, `schemas/` — impl D)

### report.py

- Findings inclusion is explicit: SARIF includes only `CONFIRMED_STATUSES`; `findings.json` includes all findings with `counts: {"by_status": {...}, "by_severity_confirmed": {...}, "confirmed": n, "unconfirmed": n}`; `report.md` executive summary counts confirmed only and has a separate "Unverified hypotheses" list (title, status, proof level, no severity emphasis). HTTP findings use the target URL as `artifactLocation.uri` when no file is present; SARIF `ruleId` = `location.rule_id` else uppercased class; `partialFingerprints.aegisDedupKey` = `finding.dedup_key`; levels critical/high -> error, medium -> warning, low/info -> note.
- `report.md` escapes all untrusted strings: replace control characters, and wrap snippets in fenced code blocks with a fence longer than the longest backtick run in the content. Never write raw evidence content; only redacted strings.
- `report.md` must contain the honesty block: "Deterministic static rules and passive HTTP checks; no exploit payloads, no authentication or business-logic testing, no LLM. Severity is a rule default and needs human triage. v0.1 does not produce proof above REPRODUCED and does not fix code automatically."
- `build_report_md` accepts `manifest` dict (for expected/unaccounted coverage, denied/pending actions, limitations) — `build_report_md(store, engagement_id, run_id, manifest=None, evidence_store=None)`; details in code.

### runner.py

- `run_scan` validates `fail_on` in `SEVERITY_ORDER` else `RunResult(status="invalid", exit_code=EXIT_INVALID)`.
- Run record persisted at start (`RUNNING`) and at end (COMPLETED/PAUSED/CANCELLED/FAILED/DENIED) in collection `runs` with the environment record and digest from §3.
- Objectives: persisted per run; legal transitions per review C4 (`PENDING -> IN_PROGRESS|SKIPPED|CANCELLED`, `IN_PROGRESS -> DONE|BLOCKED|CANCELLED`, `BLOCKED -> IN_PROGRESS`, terminal DONE/SKIPPED/CANCELLED). `objective.started`, `objective.completed`, `objective.blocked` events.
- Coverage: expected computed from inputs (see §3); supervisor-terminated agent -> `blocked` coverage with note; `pending_approval` action whose direction is not otherwise covered -> `blocked` note; after agents, compute `unaccounted`. `incomplete_reasons` collects: blocked objectives, unaccounted coverage, pending approvals, supervisor terminations.
- Exit precedence: `EXIT_INFRA` (1) > `EXIT_POLICY` (3) > `EXIT_CANCELLED` (4) > `EXIT_PAUSED` (7) > `EXIT_INCOMPLETE` (6) > `EXIT_FINDINGS` (2) > `EXIT_CLEAN` (0). Confirmed findings at severity >= `fail_on` -> 2. A paused run returns `EXIT_PAUSED` (7) and persists status PAUSED. Pre-flight scope miss -> `EXIT_POLICY` with zero actions, run record status DENIED.
- Resume: same `run_id` + same store; skip DONE objectives; restart IN_PROGRESS/BLOCKED/PENDING; verify the run record belongs to this engagement and the same RoE revision/hash (`ROE_REVISION_CHANGED` -> exit 3); CANCELLED runs cannot resume (exit 4, no actions). Budget, supervisor, findings and coverage are reloaded from the store. Duplicate evidence is acceptable; finding dedup prevents duplicates.
- Outputs written atomically (temp file + `os.replace`) with mode 0600 inside an `out_dir` created 0700. `evidence-bundle/manifest.json` signed with the signing key and includes `roe_hash` and `run_id`; presentation dirs 0700.
- `run-manifest.json` includes: `schema_version`, `run_id`, `engagement_id`, `tenant_id`, `roe_revision`, `roe_hash`, `status`, `exit_code`, `started_at`, `finished_at`, `versions` (`aegis`, `python`), `parameters` (`source_asset`, `target_url`, `fail_on`), `tools` (manifest name/version/risk_tier), `budgets` (final BudgetState), `counts`, `expected_coverage`, `coverage`, `coverage_unaccounted`, `incomplete_reasons`, `denied_actions`, `pending_approvals`, `limitations` (must include "no automated fix; remediation is manual", "in-process execution; not an OS sandbox", "rule defaults, no LLM, proof max REPRODUCED", "scope is host/CIDR/repo by default; optional signed-RoE entries add port, protocol and HTTP-method limits"; updated from the v0.1 "host scope only, no port scope" phrase by V2-01/V2-04).
- RunControl unchanged. `run_scan` also creates engagement + asset rows, appends `run.created`/`run.completed`/`run.paused`/`run.cancelled` events. `RunResult` fields: `run_id`, `engagement_id`, `status`, `exit_code`, `finding_ids`, `confirmed_findings`, `out_dir`, `manifest` (dict), `error` (str|None).

### cli.py

- Every parser (top level and subcommands) has an epilog: "Authorized use only: test systems you own or have explicit written permission to assess." Help goes to stdout; errors to stderr; no traceback, exit 5 for bad input.
- Subcommands (all also documented in README):
  - `scope init --out <draft.json> --key <keyfile> [--engagement-id eng_lab] [--include PATTERN ...] [--exclude PATTERN ...] [--hours 24] [--max-risk R1] [--allow-tool NAME ...] [--source-asset repo:local/vulnlab] [--url http://127.0.0.1:8080/]` — creates the key if the file is missing (0600), writes a DRAFT RoE JSON whose window covers now..now+hours, includes given assets (or derived from `--source-asset`/`--url` host), default allowed tools `source.list source.read code.scan http.observe` when `--allow-tool` not given, maximum_risk `R1`.
  - `scope approve --roe-in <draft> --roe-out <out> --key <keyfile> --approved-by <id>`.
  - `scope revoke --roe-in <in> --roe-out <out> --key <keyfile> --revoked-by <id>`.
  - `scope validate --roe <file> --key <keyfile>` -> JSON `{"valid": bool, "status", "signature_valid", "window_valid", "roe_hash", "errors": []}`, exit 0 valid, 3 otherwise.
  - `approve --store <db> --roe <file> --key <keyfile> --action-id <id> --approved-by <id> [--strength standard|strong] [--ttl 900]` — loads action, verifies RoE, creates signed approval (via broker/roe helpers), prints JSON `{"approval_id","action_hash","expires_at"}`, exit 0 on success, 3 if RoE invalid, 5 if action missing.
  - `run` as in main contract (accepts `--run-id`; prints JSON summary; exit code = run exit code).
  - `evidence verify --bundle <dir> [--key <keyfile>]` -> JSON result; exit 0 valid (signature invalid with key -> 1), 1 invalid.
  - `view --run-dir <dir> [--port 8765]` — binds `127.0.0.1` only; random token in query `?token=<token>`; 403 for missing/wrong token or wrong `Host` header (must be `127.0.0.1:<port>` or `localhost:<port>`); constant-time token compare; `html.escape` every dynamic value; headers `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`; serves only manifest summary, report HTML (escaped), findings (redacted), never raw evidence or files by request path. Prints the URL with token to once at startup.

### lab, schemas, README, LICENSE, .gitignore, docs

- Lab fixture as in main contract; the fake key constant must be named `LAB_FAKE_API_KEY = "sk-lab-not-a-real-key-0123456789"` and marked synthetic in the lab README.
- Schemas: `roe.schema.json`, `event.schema.json` (event `type` restricted to `EVENT_TYPES`), `finding.schema.json`, `run-manifest.schema.json`.
- README (root): identity "Cerebrus — AEGIS v0.1 core. Authorized, evidence-first red-team tool." Must include: authorization notice, one-paragraph what/why, status table (Works in v0.1 / Deferred), upstream mapping summary link to `docs/UPSTREAM_MAPPING.md` with words "implements patterns from", explicit "no automated fix / remediation is manual", "no LLM required", 5-command quickstart (scope init, scope approve, run lab, evidence verify, view), exit-code table, CI snippet with exit semantics (fail on non-zero; 2 confirmed, 3 policy, 1 infra, 6 incomplete), security notes (keys mode 0600, raw evidence may hold secrets, no OS sandbox, HMAC shared key), test command, license. Must NOT contain "autonomous hacking", "undetectable", "bypasses EDR", "guaranteed", "enterprise-grade", "drops into your pipeline", "drop-in replacement".
- `.gitignore`: `out/`, `*.db`, `*.sqlite*`, `keyfile`, `*.key`, `.cloud-attachments/`, `__pycache__/`, `*.pyc`, `roadmap-app/node_modules/`, `run-*/`.
- `examples/roe.lab.json` optional; quickstart uses `scope init`.

### docs (impl E)

In addition to main contract docs:
- Root `LICENSE` = full Apache License 2.0 text (project code is clean-room; no upstream code copied).
- `docs/LICENSE_DECISION.md`: no code copied from ARTEX (AGPL-3.0), Decepticon, PentAGI or Strix; ideas and interface semantics only; PentAGI MIT + separate EULA reviewed and not relied on; Apache-2.0 attribution required if code/text is copied later; HMAC v0.1 signing limitation and Ed25519 next step.
- `docs/pinned-sources.lock`: for each of the 4 repos: URL, license, `commit: UNPINNED — must resolve before any code import` unless a real SHA is available, plus date `2026-12-28` and note that only public README/docs were used.
- `docs/PROVENANCE.md`: one row per module mapping to upstream inspiration and "clean-room" status; state that the brief and `docs/ARCHITECTURE_MVP.md` synthesized upstream docs.
- `docs/UPSTREAM_MAPPING.md`: one row per brief capability (the 11 capability matrix rows) with `adopted in v0.1 / deferred / rejected`, file path, upstream inspiration.
- `docs/PRODUCT_CHARTER.md`: first user, authorized assets, windows, approver roles, explicit v1 non-goals, gate table (`G0–G5: partial in v0.1`, `G6–G11: not started`), host-scope-not-port-scope note, "v0.1 is not a sandbox for hostile code".
- `docs/THREAT_MODEL.md`: trust boundaries (CLI/operator, control plane store, policy gate, egress, in-process runner, evidence store, target, optional model gateway), abuse cases (scope escape, DNS rebinding, redirect, approval replay/forgery, audit failure, evidence tampering, prompt injection in target/repo content, secret leakage, key theft, XSS in viewer/reports, runaway budget), mitigations in v0.1 and residual risks/deferrals.
- `docs/adr/0001`–`0008` as in main contract, plus the approval-signing and exit-code decisions.
- `docs/review-process.md`: how the expert panel + implementer loop works and where reports live.
- `AGENTS.md`: rules for agents in this repo.

## 6. Round 1 addendum (binding)

See `docs/reviews/fix-round-1-brief.md` for the binding decisions from the round-1 code review: resume environment comparison, denied-run-id guard, approval scoping, run-scoped findings/bundles, tenant scoping in report/coverage, `AEGIS-XSS-001` definition-line exclusion, FIXED action independence, README pause/cancel and CI fixes.
