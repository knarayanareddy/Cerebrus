# AEGIS v1.0 extension — binding contract (Phase 08 and deferred items)

This file is binding for the v1.0 expansion. It extends `docs/ARCHITECTURE_MVP.md` and
`docs/ARCHITECTURE_MVP_ADDENDUM.md` and does not break any v0.1 behavior or test.
Read `AGENTS.md`, the v0.1 contract, and this file before you edit code.

Date: 2026-12-29. Core language: Python 3.12, standard library only.

v2 extension: `docs/ARCHITECTURE_V2.md` (Wave 3, V2-07..V2-10) and
`docs/adr/0014-planner-state-models.md` (additive `aegis/models.py` contract change)
extend this contract. They do not weaken any trust rule here.
Optional adapters may import `psycopg` lazily when present and must fail closed with a
clear error when it is missing. Go and Node code live in `controlplane/` and `console/`.

## 1. Scope of this increment

Build the deferred capabilities from the roadmap brief:

1. Phase 08: remediation worker, constrained patch generation, draft pull requests,
   regression-test generation, automated clean-retest loop.
   Finding state machine still uses only `FIX_READY` / `RETEST_REQUIRED` / `FIXED`
   for remediation; no new finding states.
2. R2 active validation tools and R3 proof validation tools in the default registry.
   `IMPACT_DEMONSTRATED` is produced only for a lab target with a signed strong R3
   approval and independent verification. R4 stays denied.
3. LLM-backed specialists, tiered model routing with real providers, semantic memory
   with an optional pgvector backend. Built-in deterministic agents still need no LLM.
4. Go control plane, PostgreSQL 16 + pgvector, transactional outbox, REST/SSE API,
   React/TypeScript console, agent-tree/exploration graph view, read-only GraphQL,
   optional Neo4j sync adapter, dashboards, OpenTelemetry OTLP export, Docker and
   Kubernetes manifests.
5. OS isolation for terminal, Python, browser and R3 proof execution using Linux
   namespaces (user, mount, PID, network, IPC, UTS) plus resource limits. The old
   in-process tools stay for R0/R1. A Docker runner adapter is provided but not
   required.
6. Browser, terminal and Python sessions, MCP server and client adapters, signed
   skill packs, SARIF baseline suppression, watch mode, multi-user auth in the
   control plane, encryption at rest for evidence, CLI pause/cancel, and Ed25519
   signing.

Honesty rules: report only what you ran. Do not describe an adapter as tested against
a service you did not start. Tests for external systems use local loopback fakes, or
`pgserver` when it is available in the test venv.

## 2. Environment and commands

- Go: `/workspace/chats/186f5358ba4d2835c4843a04/.tools/go/bin/go` (go1.23.4). Add it to
  PATH in every command. No Go toolchain in the default PATH.
- Node: `node` v24.22.1 and `npm` are on PATH. Network access works.
- PostgreSQL/pgvector test venv: `.tools/venv/bin/python` has `pgserver` (PostgreSQL 16
  with the `vector` extension) and `psycopg[binary]`. System `python3` does not.
  Tests that need Postgres must skip cleanly when `psycopg`/`pgserver` are absent and
  run when `.tools/venv/bin/python -m unittest ...` is used.
- Sandbox: `unshare -Urnm` works in this VM.
- Python tests: `python3 -m unittest discover -s tests -t .` (353 tests existed before
  this increment; all must keep passing). Agents run their own targeted tests; the
  orchestrator runs the full suite.
- Never use real external targets in tests. Loopback and local files only.
- Never print or commit keys, tokens or secrets. Test keys are generated in temp dirs.

## 3. Ownership (do not edit files owned by another agent)

| Workstream | Owned files |
|---|---|
| Orchestrator | `aegis/models.py`, `docs/ARCHITECTURE_V1.md`, `README.md`, `AGENTS.md`, `docs/reviews/*` |
| Identity | `aegis/crypto.py`, `aegis/roe.py`, `aegis/evidence.py`, `tests/test_crypto.py`, `tests/test_ed25519.py`, `tests/test_evidence_encryption.py`, `tests/test_evidence.py` (only if needed, keep existing assertions) |
| Execution | `aegis/sandbox.py`, `aegis/sessions.py`, `aegis/tools_active.py`, `aegis/tools.py`, `aegis/policy.py` (only targeted additions for new tools), `aegis/findings.py`, `aegis/proof.py`, `tests/test_sandbox.py`, `tests/test_sessions.py`, `tests/test_tools_active.py`, `tests/test_proof.py`, `tests/test_findings.py` (additive only) |
| Remediation | `aegis/remediation.py`, `aegis/forge.py`, `aegis/retest.py`, `tests/test_remediation.py`, `tests/test_forge.py`, `tests/test_retest.py`, `tests/test_e2e_remediation.py` |
| Reasoning | `aegis/providers.py`, `aegis/gateway.py`, `aegis/specialists.py`, `aegis/memory.py`, `aegis/graph.py`, `tests/test_providers.py`, `tests/test_gateway_v2.py`, `tests/test_specialists.py`, `tests/test_memory.py`, `tests/test_graph.py`, `tests/pg_support.py` |
| Data | `aegis/pgstore.py`, `aegis/outbox.py`, `migrations/0001_init.sql`, `tests/test_pgstore.py`, `tests/test_outbox.py`, `tests/pg_support.py` (create it; Reasoning imports it), `scripts/pg_smoke.py` |
| Control plane | `controlplane/**`, `schemas/openapi.yaml`, `aegis/worker.py`, `tests/test_worker.py` |
| Delivery | `aegis/cli.py`, `aegis/runner.py`, `aegis/report.py`, `aegis/watch.py`, `aegis/baseline.py`, `aegis/skills.py`, `aegis/mcp.py`, `aegis/telemetry.py`, `aegis/viewer.py`, `schemas/*.json` (except openapi), `examples/**`, `skills/**`, `tests/test_cli_v2.py`, `tests/test_runner_v2.py`, `tests/test_report_baseline.py`, `tests/test_watch.py`, `tests/test_skills.py`, `tests/test_mcp.py`, `tests/test_telemetry.py`, `tests/test_cli_remediation.py` |
| Frontend/Deploy | `console/**`, `deploy/**` (Docker, compose, k8s, observability), `tests/test_deploy_manifests.py` |
| All agents | add new test files only in your row; never edit another agent's test file |

Compatibility: existing public functions keep their signatures. Add optional keyword
arguments at the end. Existing tests must pass unchanged (except additive tests).

## 4. Shared model additions (already applied by orchestrator)

`aegis/models.py` now has:

- `EvidenceArtifact.encrypted: bool = False`, `EvidenceArtifact.encryption: str = ""`
  (parsed in `from_dict`).
- New store collections: `remediations`, `jobs`, `outbox`, `memories`, `skills`,
  `graph`, `sessions`, `watches`, `approvals_audit` (existing).
- New event types: `run.started`, `finding.proof_upgraded`, `remediation.created`,
  `remediation.verified`, `remediation.rejected`, `pr.draft_created`,
  `retest.started`, `retest.completed`, `approval.created` (exists),
  `memory.created`, `memory.retrieved`, `model.called`, `model.failed`,
  `sandbox.created`, `sandbox.destroyed`, `skill.loaded`, `auth.login`,
  `auth.failed`, `watch.tick`, `outbox.published`, `job.queued`, `job.completed`,
  `job.failed`.
- `PROOF_LEVELS` tuple and `REMEDIATION_STATUSES` tuple.

Do not add fields to `Finding` or `RoE` unless listed above. Use document collections
for remediation/retest records.

## 5. Identity: crypto, Ed25519, encrypted evidence

### 5.1 `aegis/crypto.py` (pure Python stdlib, no dependencies)

- `class CryptoError(ValueError)`.
- Ed25519 per RFC 8032 (Ed25519, SHA-512, no prehash, `dom2` not needed):
  - `ed25519_generate() -> tuple[bytes, bytes]` (32-byte seed, 32-byte public key)
  - `ed25519_public_key(seed: bytes) -> bytes`
  - `ed25519_sign(seed: bytes, message: bytes) -> bytes` (64 bytes)
  - `ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool`
    (False on any malformed key/point/length; reject `S >= L`; reject non-canonical
    encodings; no exceptions)
- `@dataclass(frozen=True) class SigningKey`:
  - fields: `scheme: str` (`"hmac-sha256"` or `"ed25519"`), `material: bytes`
    (HMAC key or Ed25519 seed), `public: bytes | None = None`.
  - `key_id() -> str`: `"hmac-sha256:" + sha256(material)[:8]` or
    `"ed25519:" + sha256(public)[:8]` (lowercase hex).
  - `sign(message: bytes) -> str`: `"hmac-sha256:" + hex`, or `"ed25519:" + hex`.
  - `verify(message: bytes, signature: str) -> bool`: scheme prefix must match; never
    raises; False on bad format/type.
- `generate_signing_key(scheme: str = "ed25519") -> SigningKey` (scheme `"hmac-sha256"`
  gives 32 random bytes; anything else -> CryptoError).
- `save_signing_key(path, key) -> None` (mode 0600; parent dirs created):
  - HMAC: same hex text file as `aegis.roe.save_key` (compatible).
  - Ed25519: UTF-8 JSON `{"scheme":"ed25519","private_key":"<64 hex>","public_key":"<64 hex>","version":1}` + newline.
- `load_signing_key(path) -> SigningKey`: refuse group/other permission bits
  (`ValueError("KEY_PERMISSIONS_TOO_OPEN")`); JSON -> Ed25519 (validate public key
  matches seed); otherwise hex text of >= 32 bytes -> HMAC (existing `load_key` rules).
  Invalid JSON/keys -> `ValueError("KEY_INVALID")`.
- `coerce_signing_key(key: bytes | SigningKey) -> SigningKey`: bytes -> HMAC key
  (validate length >= 32; shorter -> ValueError("KEY_INVALID")); SigningKey returned.
- AEAD: `aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes` and
  `aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes` implementing
  ChaCha20-Poly1305 (RFC 8439) with a random 12-byte nonce. Blob format:
  `b"AEGIS1" + nonce(12) + ciphertext + tag(16)`. Decrypt raises
  `CryptoError("DECRYPT_FAILED")` on wrong key, bad tag, short blob or bad magic.
  Key must be exactly 32 bytes (`CryptoError("INVALID_KEY_LENGTH")`).
- `is_encrypted(blob: bytes) -> bool` (starts with `b"AEGIS1"`).
- `derive_key(secret: bytes, info: str, length: int = 32) -> bytes` (HKDF-SHA256,
  salt = 32 zero bytes or optional `salt: bytes = b""`; info UTF-8).
- Tests: RFC 8032 test vectors 1, 2, 3 must pass; RFC 8439 ChaCha20-Poly1305 AEAD
  vector must pass; round-trip; tamper detection; key file round-trip and permissions.
  Pure Python is acceptable (Ed25519 sign about tens of ms).

### 5.2 `aegis/roe.py` and approvals

- Every function that took `key: bytes` also accepts `SigningKey`
  (`bytes | SigningKey`), coerced with `coerce_signing_key`.
- `sign_roe` uses `key.sign(roe_hash(roe).encode("utf-8"))`;
  `verify_roe` uses `key.verify(...)`. Signature format is `<scheme>:<hex>`.
  HMAC behavior and format stay byte-for-byte identical for bytes keys.
- `approval_key_id(key)` = coerced key's `key_id()`.
- `sign_approval` signs `approval_hash(unsigned).encode("utf-8")` with the key;
  `verify_approval` checks `key_id`, scheme and signature. Never raises.
- `generate_key`, `save_key`, `load_key` stay as they are (HMAC hex).
- Tests: existing Ed25519 RoE approve/sign/verify/revoke/revise, approval sign/verify;
  tamper tests; HMAC compatibility.

### 5.3 `aegis/evidence.py`

- Constructor: `EvidenceStore(root, *, max_bytes=5_000_000, cipher_key: bytes | None = None)`.
  Existing calls keep working (no encryption when `cipher_key` is None).
- When `cipher_key` is set (32 bytes; invalid -> `EvidenceError("INVALID_CIPHER_KEY")`):
  - Raw and redacted files on disk are ciphertext: `aead_encrypt(cipher_key, data,
    aad=f"{evidence_id}:raw".encode())` or `...:redacted`.
  - Artifact `sha256`/`redacted_sha256` stay hashes of the plaintext bytes.
  - Artifact records `encrypted=True`, `encryption="chacha20-poly1305"`; metadata file
    stores the same dict.
  - `get_raw`/`get_redacted`/`get_redacted_text` decrypt when `encrypted` is True;
    tamper/wrong key raises `EvidenceIntegrityError("DECRYPT_FAILED")`.
  - `verify` decrypts and hash-checks; `meta` copy check still applies.
  - `export_bundle(..., key=None, ...)`: manifest signature may now use a `SigningKey`
    or bytes. Signature format `<scheme>:<hex>` over `canonical_json(manifest without
    signature)`. Encrypted artifacts are copied as ciphertext. Manifest `files` maps
    relative path -> sha256 of the stored bytes (ciphertext). Manifest includes
    `"encrypted": true` when any artifact is encrypted. Text note unchanged.
  - `verify_bundle(bundle_dir, *, key=None, cipher_key=None) -> dict`: existing keys
    `valid`, `errors`, `checked`, `signature_valid`; add `encrypted_artifacts: int`.
    File hashes are checked against stored bytes. If `cipher_key` is given, encrypted
    artifacts are decrypted and plaintext hashes are checked too; wrong key -> invalid.
    With an encrypted artifact and no `cipher_key`, integrity can still be valid.
    `key` may be bytes or `SigningKey`; signature scheme prefix must match.
  - Existing bundle behavior for unencrypted artifacts is unchanged.
- `EvidenceStore.put(..., encrypt: bool | None = None)` optional override? Not needed;
  constructor decides. Add nothing else.
- Runner integration is owned by Delivery: it will pass `cipher_key=derive_key(...)`
  when `--encrypt-evidence` is set.

## 6. Execution: OS sandbox, sessions, R2/R3 tools, proof

### 6.1 `aegis/sandbox.py`

- `class SandboxUnavailable(RuntimeError)` with `.code` (`"SANDBOX_UNAVAILABLE"`).
- `@dataclass SandboxResult`: `exit_code: int`, `stdout: str`, `stderr: str`,
  `timed_out: bool`, `duration_ms: int`, `backend: str`, `network: str`,
  `truncated: bool`, `cleanup: str`.
- `probe_sandbox() -> dict`: `{"backend": "unshare"|"rlimit-only"|"unavailable",
  "isolated": bool, "details": {...}}`. Runs a small self-test (e.g. hostname/ns
  check) with a short timeout.
- `run_sandboxed(argv: list[str], *, cwd: str | Path, env: dict | None = None,
  stdin: bytes | None = None, timeout_seconds: float = 30,
  network: str = "none"|"loopback", writable: bool = False,
  max_output_bytes: int = 65536, max_memory_mb: int = 256,
  max_cpu_seconds: int = 30, max_pids: int = 64, allow_insecure: bool = False)
  -> SandboxResult`.
  - Default backend is `unshare` (Linux user+mount+PID+network+IPC+UTS namespaces)
    executed as a subprocess so a crash cannot affect the caller. Build a minimal
    chroot/rootfs with read-only binds of system runtime dirs (`/usr`, `/bin`, `/lib`,
    `/lib64`, `/usr/local` when present), a fresh `/tmp` and `/scratch`, and only the
    given `cwd` (read-only unless `writable=True`, then a copy-on-write style copy is
    writable; the original host `cwd` must never change). No host `/root`, `/home`,
    `/workspace`, chat folder, key files or project tree is visible. No network:
    new net namespace with loopback down; `network="loopback"` brings `lo` up inside
    the namespace only (for local lab proof). `env` is replaced (default
    `PATH=/usr/bin:/bin`, `HOME=/tmp`, `LANG=C.UTF-8`, `PYTHONNOUSERSITE=1`); never
    inherit the host environment.
  - Enforce RLIMIT_CPU, RLIMIT_AS, RLIMIT_FSIZE, RLIMIT_NOFILE, RLIMIT_NPROC; output
    caps with truncation marker; timeout kills the process group; scratch is destroyed
    and `cleanup="destroyed"` on return.
  - If the unshare backend cannot start and `allow_insecure` is False -> raise
    `SandboxUnavailable("SANDBOX_UNAVAILABLE")` (fail closed). If `allow_insecure` is
    True, fall back to a plain subprocess with rlimits and return
    `backend="rlimit-only"`; callers must show that this is not an OS sandbox.
  - `DockerSandbox` / `run_docker_sandboxed(...)` optional adapter that shells out to
    `docker run --rm --read-only --network none --cap-drop ALL --pids-limit ...` with
    an explicit image; raises `SandboxUnavailable("DOCKER_UNAVAILABLE")` when docker is
    missing. Unit-test command construction only; label it unverified when docker is
    absent.
- Tests (real unshare on this VM): host marker file in `/workspace` or `/tmp` not
  readable inside; `network="none"` cannot connect to a loopback test server on the
  host; timeout kills a sleeping child; write to read-only cwd fails; writable scratch
  works and is removed; env does not leak a canary variable; output truncation.

### 6.2 `aegis/sessions.py`

- Session records live in store collection `sessions` with `{session_id, session_type,
  engagement_id, tenant_id, asset, status, cursor, chunks: [{seq, stdout, stderr,
  exit_code, at, timed_out}], created_at, updated_at}`. Output is redacted and capped.
- `SessionManager(store, evidence_store, sandbox_runner=run_sandboxed)`:
  - `terminal(session_id=None, *, engagement_id, tenant_id, asset, source_root,
    command, timeout_seconds=30, actor, network="none") -> dict`: runs `/bin/sh -c
    command` inside the sandbox with the asset source copied read-only (writable
    scratch), returns the chunk and updated session; records evidence artifact
    `kind="session_output"`; stores cursor. Reject command > 4096 bytes, timeout >
    60 s. Never runs on the host when sandbox is unavailable (raise ToolError
    `SANDBOX_UNAVAILABLE`).
  - `python(session_id=None, ...)` same with `python3 -I -S -c code` (stdlib only,
    no site), code <= 65536 bytes, timeout <= 60 s.
  - `browser(session_id=None, ...)`: real adapter only when `BROWSER_DRIVER` command
    is configured (default checks `playwright` python module or `chromium` binary);
    otherwise raises `ToolError("BROWSER_UNAVAILABLE")` with an honest message.
    Provide `BrowserUnavailable` test and a fake driver test that exercises the
    envelope (URL allowlist already checked by egress; screenshot bytes stored as
    evidence; text capped).
  - `cancel(session_id)` marks CANCELLED; later calls refuse.
  - No raw secrets in chunks (redact via `redact_text`).

### 6.3 `aegis/tools_active.py` and `aegis/tools.py`

- `default_registry()` still returns the 4 v0.1 tools and adds the new tools (import
  `register_active_tools` from `tools_active.py`; no circular import).
- New tools (all reject unknown params with `ToolError("MALFORMED_ACTION")`):
  1. `http.active_probe` R2, permissions `["net.egress", "active.validation"]`,
     params `{"url": str, "checks": list[str] optional (subset of ["reflection",
     "headers"]) default ["reflection"], "canary": str optional matching
     ^[A-Za-z0-9_-]{8,32}$}`. Behavior: egress check + pinned-IP HTTP GET only
     (reuse helpers in `tools.py` or import them; no request body), max 4 requests,
     appends `?q=<canary>` (canary is generated when omitted; use
     `secrets.token_hex(8)` prefixed `AEGIS`), returns `{"url", "final_url", "status",
     "canary", "reflected": bool, "reflection_sink": "html"|"none",
     "headers": {...}, "requests_made", "resolved_ip", "redirects"}`. Non-2xx is
     still a result (not an error). TLS/redirect rules as `http.observe`.
     `reflected` is True only when the exact canary appears in body text; never
     records script payloads. Output redacted.
  2. `terminal.session` R2, permissions `["sandbox.exec"]`, params
     `{"asset": str, "command": str, "timeout_seconds": int optional 1..60,
     "session_id": str optional}`.
  3. `python.session` R2, permissions `["sandbox.exec"]`, params
     `{"asset": str, "code": str, "timeout_seconds": int optional 1..60,
     "session_id": str optional}`.
  4. `browser.session` R2, permissions `["sandbox.exec", "browser"]`, params
     `{"asset": str, "url": str, "action": "text"|"screenshot" optional "text",
     "session_id": str optional}`. URL must pass scope + egress check before any
     browser attempt. Returns `BROWSER_UNAVAILABLE` when no driver exists.
  5. `proof.lab_demo` R3, permissions `["sandbox.exec", "lab.proof"]`, params
     `{"asset": str, "url": str, "rule_id": str, "canary": str optional,
     "session_id": str optional}`. Hard constraints: URL host must be loopback
     (`127.0.0.1`, `::1`, `localhost`) else `ToolError("LAB_ONLY_TARGET")`; asset root
     from `context.asset_roots[asset]` must contain the lab marker file
     `labs/vulnerable_app/app.py` or an app file whose sha256 matches the known lab
     app marker string `AegisVulnLab/0.1` (refuse other code with
     `ToolError("LAB_APP_REQUIRED")`); run a fixed Python harness inside
     `run_sandboxed(network="loopback")`: copy the lab app into scratch, start it on
     an ephemeral loopback port inside the sandbox, send canary requests, stop it,
     destroy sandbox. Supported rule ids: `AEGIS-XSS-001` (GET `/?q=<canary-tag>`
     with `<b id="<canary>">x</b>` and require the raw tag reflected),
     `AEGIS-SECRET-001` (GET `/debug`, require `api_key` field present but redact the
     value; report only `key_present: true` and key prefix class, never the value),
     `AEGIS-SQL-001` (GET `/search?q=' OR '1'='1`, require `results` non-empty while
     a control query returns no match? use marker comparison). Unsupported rule ->
     `ToolError("PROOF_UNAVAILABLE")`. Output: `{"rule_id","url","asset","canary",
     "impact_demonstrated": bool, "observations": [...], "cleanup":
     "sandbox_destroyed", "proof_level": "IMPACT_DEMONSTRATED" if true else
     "OBSERVED", "requests_made"}`. Never echoes secrets. `max_requests` 4.
- `aegis/policy.py`: no bypass. New tools go through the same generic scope branch.
  Add checks only if needed so `http.active_probe`/`browser.session`/`proof.lab_demo`
  require `url` and validate it like `http.observe` (parse, forbidden literal host,
  scope); `terminal.session`/`python.session` require `asset` scope check. Keep all
  v0.1 reason codes and behavior; add reason code catalog entries only (no renames).
  R2/R3 approval rules already work from the trusted manifest risk tier.
- `aegis/findings.py`: add
  `record_proof(finding_id, *, proof_level, actor, run_id, verification_evidence_refs,
  verification_action_id=None, reason="") -> Finding`.
  - Only for existing findings in status `VALIDATED`; target `proof_level` must be
    `IMPACT_DEMONSTRATED` and strictly greater than current (else
    `TransitionError("PROOF_LEVEL_INVALID")` / `"PROOF_LEVEL_DOWNGRADE"`).
  - `run_id` non-empty (`VALIDATION_RUN_REQUIRED`), `actor` non-empty and
    `actor != finding.created_by`, and actor must start with `agent:` or `user:` or
    `operator:` (else `SELF_VERIFICATION_FORBIDDEN`).
  - Evidence checks like VALIDATED: refs non-empty, exist, same engagement/tenant,
    hash-valid, not already in `verification_evidence_refs`; each artifact needs
    `source.action_id` non-empty and different from every discovery action id; at
    least one ref must have `source.tool == "proof.lab_demo"`; if
    `verification_action_id` is given it must differ from discovery action ids. All
    referenced actions' evidence must not be the same action as the discovery action.
  - Append refs, set `proof_level`, history entry with `event: "proof_upgraded"`,
    `from_status`/`to_status` both VALIDATED, `actor`, `at`, `reason`, `proof_level`,
    `run_id`; append event `finding.proof_upgraded`; persist.
- `aegis/proof.py`: `ProofRunner(store, evidence_store, findings, broker_factory,
  roe, asset_roots, registry=default_registry(), run_id=None, actor_prover=
  "agent:prover", actor_verifier="agent:proof_verifier")`:
  - `prepare(finding_id) -> dict`: finding must be VALIDATED with location rule_id in
    supported set and an asset root; builds two Action objects (`proof.lab_demo` with
    `asset`, `url` from finding location or roe, `rule_id`) for prover and verifier
    with different ids; returns `{"actions": [{"role","action_id","action_hash",
    "action": Action}], ...}` without executing (so the CLI can print ids; actions
    are saved in store collection `actions` with status `pending_approval`? Save as
    `created` via store.put so `aegis approve` can load them).
  - `execute(finding_id, *, action_id_prover, action_id_verifier) -> dict`: loads the
    actions from store, executes prover then verifier through the broker (each
    consumes its own signed strong approval), requires both `executed`, both evidence
    artifacts hash-valid, both outputs `impact_demonstrated is True` with same
    `rule_id`/`asset` and `cleanup == "sandbox_destroyed"`, action ids distinct and
    different from discovery action ids. Creates/uses a run record in `runs`
    (`status="COMPLETED"`, `kind="proof"`, `engagement_id`, `tenant_id`, `roe_hash`)
    as `run_id`, then calls `findings.record_proof(...)`. Returns
    `{"status": "proved"|"pending_approval"|"failed", "proof_level", "evidence_refs",
    "action_ids", "error"?}`. Never raises for policy/tool denials; returns a status.
    Approval consumption is single-use; the second action needs its own approval.
  - No new agent is added to the default `run_scan` flow; `prove` is explicit.

## 7. Remediation, draft PRs, retest (Phase 08)

### 7.1 `aegis/remediation.py`

- `@dataclass PatchConstraints`: `max_files=3`, `max_changed_lines=80`,
  `max_new_lines=120`, `max_attempts=1`, `allow_new_dependencies=False`,
  `allowed_extensions` default code-like list.
- `class RemediationError(Exception)` with `.code`.
- `RemediationWorker(store, evidence_store, findings, *, sandbox_runner=run_sandboxed,
  gateway=None, forge=None, constraints=None, work_root=None, now_fn=None)`.
- `generate(finding_id, *, source_root, source_asset, actor="agent:remediator") -> dict`:
  1. Load finding; must be `VALIDATED` (else `RemediationError("FINDING_NOT_VALIDATED")`);
     reject if `finding.created_by == actor`? Not required; actor is remediation.
     Require location `file` and `rule_id`, and source file exists under
     `source_root`. Reject paths escaping root.
  2. Create remediation id `rem_...`, record in collection `remediations` with
     `status="DRAFT"`, `finding_id`, `engagement_id`, `tenant_id`, `rule_id`,
     `source_asset`, `source_file`, `source_root_digest` (sha256 over sorted file
     paths+hashes, capped 500 files/20 MB like runner), `base_sha256`.
  3. Build a fresh worktree copy of `source_root` under
     `work_root or tempdir/remediation/<remediation_id>/worktree` (copy only files;
     skip `.git`, `node_modules`, `__pycache__`, venvs; refuse symlinks). The original
     `source_root` is never modified. Only the finding's file, the generated regression
     test file, and (when required) stdlib import lines in the finding's file may
     change.
  4. Deterministic fixers (no LLM required; LLM may only propose a candidate diff
     through `gateway` if configured and is still subject to every check):
     - `AEGIS-SECRET-001`: replace the literal assignment on the finding line with an
       environment lookup `os.environ.get("AEGIS_SECRET_<UPPER_NAME>", "")`; add
       `import os` at top if missing. (Python only; other languages ->
       `UNSUPPORTED_RULE`.)
     - `AEGIS-DEBUG-001`: `DEBUG = True` / `debug=True` -> `False`; `FLASK_DEBUG=1` ->
       `FLASK_DEBUG=0`.
     - `AEGIS-TLS-001`: `verify=False` -> `verify=True`.
     - `AEGIS-XSS-001`: for `render_template_string(TEMPLATE, q=q)` replace the
       user value argument with `html.escape(q)` and add `import html` if missing;
       for `|safe` remove `|safe`; for `innerHTML = X` -> `textContent = X`.
       (Only exact, narrow patterns; otherwise `UNSUPPORTED_RULE`.)
     - Anything else -> store `status="REJECTED"`, `reason="UNSUPPORTED_RULE"`,
       return the record; do not write a patch.
  5. Produce a unified diff with `difflib.unified_diff` (paths relative, a/ b/
     prefixes); compute `patch_sha256`. Explain `root_cause`, `assumptions` list,
     `behavior_changes` list, `tests_added` list, `residual_risk`.
  6. Constraint checks (all recorded in `verification`, any failure -> `REJECTED`
     with a reason code, worktree discarded):
     - Changed files subset of {finding file, regression test path}; count <=
       max_files.
     - Changed lines <= max_changed_lines, added lines <= max_new_lines.
     - No new dependency lines: added lines must not contain `pip install`, `npm
       install`, `requirements`, `import` of non-stdlib third-party modules, `from
       <third-party> import`, `require(` of new packages, or edits to dependency
       manifests (`requirements*.txt`, `package.json`, `pyproject.toml`, `go.mod`,
       `Gemfile`, etc.). Only stdlib imports (`os`, `html`) allowed.
     - No new secrets: run `scan_text` on patched file; the original finding's
       `(rule_id, sink_fingerprint)` must be gone; no new hits with rule ids
       `AEGIS-SECRET-001` in added lines (and no other new rule ids on the finding
       file). Added lines run through redaction patterns; a literal that matches a
       secret pattern rejects the patch.
     - Regression test generated from evidence, not from chat: write
       `tests/test_aegis_regression_<remediation_id>.py` in the worktree with a
       unittest that asserts the vulnerable pattern is absent and the hardened
       pattern is present for the fixed lines. Run it in the sandbox (network none,
       read-only worktree copy) and require pass.
     - If the worktree has a `tests/` package with `test_*.py` files, run
       `python3 -m unittest discover -s tests -t .` in the sandbox (timeout 120 s,
       network none); failure -> `REJECTED` (`PROJECT_TESTS_FAILED`). If there are no
       project tests, record `tests_passed=None` (do not claim tests ran).
  7. On success: store `status="VERIFIED"`, `diff`, `files_changed`,
     `verification`, `worktree_dir`, `branch_name` (`aegis/fix-<finding short>-<rem
     short>`), and a redacted evidence artifact (`kind="remediation_patch"`,
     `media_type="application/json"`, actor) saved in store; append events
     `remediation.created`, `remediation.verified` (or `.rejected`); transition the
     finding `VALIDATED -> FIX_READY` through `findings.transition` with
     actor=actor, reason `REMEDIATION_VERIFIED`, run_id=finding.validated_run_id or
     `finding.discovered_run_id` (must be non-empty; if missing, keep FIX_READY
     transition optional: call with `run_id` of remediation? `transition` to
     FIX_READY has no run requirement beyond history; pass `run_id=""` is allowed if
     signature permits; use finding.discovered_run_id or None). Record
     `remediation_id` and evidence id in return record.
  8. `publish(finding_id, *, remediation_id=None, repo=None, base_branch="main") ->
     dict`: only for a `VERIFIED` remediation; calls `forge.create_draft_pr(...)`.
     `forge=None` -> `RemediationError("FORGE_NOT_CONFIGURED")`. On success stores
     `pr` info, `status="PUBLISHED"`, event `pr.draft_created`. Never merges, never
     pushes to the base branch, never deploys, never changes review status.
- Helper `fixers` must be pure per-line/limited-file edits. Cap generation attempts
  (`constraints.max_attempts`); no unbounded rewrite loop.

### 7.2 `aegis/forge.py`

- `class ForgeError(Exception)` with `.code`.
- `LocalGitForge(repo_root, *, branch_prefix="aegis/fix", protected_branches=("main",
  "master", "production"), out_dir=None)`: copies/worktree directory containing the
  patched tree; initializes a local git repo when absent (test fixtures may pre-init
  with a base commit), creates branch `<prefix>-<remediation_id>` (never a protected
  branch), commits only changed files with a signed-off-style message, writes
  `pr_body.md` next to the worktree, returns
  `{"provider": "local", "draft": True, "branch", "commit", "base_branch",
  "files", "pr_body_path", "merged": False, "pushed": False}`. Uses `git -C`;
  never calls push/merge/remote.
- `GitHubDraftForge(token, repo, *, api_base="https://api.github.com",
  base_branch="main", http=None)`: uses urllib (injectable transport for tests) with
  `Authorization: Bearer <token>`, `Accept: application/vnd.github+json`,
  `X-GitHub-Api-Version: 2022-11-28`; requires `repo` matches `^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`,
  refuses protected base names? (base_branch is caller-provided allowlist; head
  branch always starts `aegis/fix-` and differs from base). Flow: GET base ref ->
  create branch ref -> create blobs/tree/commit (or Contents API per file) -> POST
  `/repos/{repo}/pulls` with `{"title","head","base","body","draft": true}`. If the
  response has `draft != true` -> ForgeError("NOT_DRAFT"). Never calls merge,
  deployments, review, or branch protection endpoints. Tests with a fake HTTP server
  or transport asserting method/path/body (`draft: true`), redacted body, no merge
  call, rollback/cleanup behavior on failure.

### 7.3 `aegis/retest.py`

- `RetestWorker(store, evidence_store, findings, *, roe, signing_key, run_scan_fn=None,
  now_fn=None)`.
- `retest(finding_id, *, source_root, source_asset, out_dir, actor="agent:retester",
  environment_digest=None, run_id=None) -> dict`:
  1. Finding must be in `RETEST_REQUIRED` (else `RemediationError("FINDING_NOT_RETEST_REQUIRED")`),
     with `discovered_run_id`. Caller passes a **clean** source tree (fresh copy from
     the patched commit); the worker copies it to a fresh temp dir, never reuses the
     remediation worktree, and never modifies the original.
  2. Starts a new run (`run_id = run_id or new_id("run")`), new out dir
     (`out_dir/retest-<run_id>`), calling `run_scan` (injected or imported lazily)
     with the same `roe`, `signing_key`, `source_asset`, clean `source_root`,
     optional target URL from finding location (`location.url` host or finding asset
     if it is a URL? Only pass `target_url` if caller supplies `target_url`), new
     store path (same store file path if given; SQLite store is shared) and same
     engagement. It writes its own run record with `environment_digest`. Append
     `retest.started` event.
  3. After the run: load new run record (`runs`, run_id) and its status. If not
     `COMPLETED` -> transition finding to `CANNOT_CONFIRM` with reason
     `RETEST_RUN_INCOMPLETE`, evidence refs if any, return `{"outcome":
     "CANNOT_CONFIRM", ...}`.
  4. Environment comparison: effective digest = caller `environment_digest` or run
     record `environment_digest`; must be non-empty and equal
     `finding.discovery_environment_digest`; mismatch -> `CANNOT_CONFIRM` with reason
     `ENVIRONMENT_MISMATCH` (never FIXED).
  5. Reproduced check: look for a finding in the new run with the same `dedup_key`
     (or same rule_id/asset/location sink) whose status is confirmed (VALIDATED or
     later). If found -> transition `RETEST_REQUIRED -> VALIDATED` with
     actor, reason `STILL_REPRODUCIBLE`, run_id=new run; record retest attempt; return
     `{"outcome": "STILL_REPRODUCIBLE", "finding_status": "VALIDATED", ...}`.
  6. Fixed check: choose fresh retest evidence ids from the new run's evidence
     artifacts (saved with `source.run_id` or action ids belonging to new run; e.g.
     the new `code.scan`/recon evidence for the finding's file/asset) that are
     non-empty, valid, same engagement/tenant and not already in the finding's
     `evidence_refs`. If none -> `CANNOT_CONFIRM` with `NO_FRESH_EVIDENCE`.
     Transition `RETEST_REQUIRED -> FIXED` with `retest_run_id=new run_id`,
     `retest_evidence_refs`, `retest_environment_digest=effective_digest`, actor,
     reason `RETEST_CLEAN_FIXED`, run_id=new run. Return `{"outcome": "FIXED",
     "finding_status": "FIXED", "retest_run_id", "evidence_refs"}`. Append
     `retest.completed`; never delete or alter original run artifacts.
  - Store a `retest` record in collection `remediations`? No: collection
    `remediations` is for remediation records; retest record in collection `runs`
    obj_id `retest:<finding_id>:<run_id>` with the result.
  - If transition fails (`TransitionError`), return `{"outcome": "ERROR",
    "error": exc.code}` and persist the failure record; do not leave partial FIXED.
- End-to-end test with lab copy: XSS finding validated -> remediation generate
  (VERIFIED, finding FIX_READY) -> set finding RETEST_REQUIRED (via
  `findings.transition(FIX_READY -> RETEST_REQUIRED, actor, reason)` after publish)
  -> retest on fixed copy -> FIXED with fresh evidence; retest on unfixed copy ->
  STILL_REPRODUCIBLE/VALIDATED; environment mismatch -> CANNOT_CONFIRM. For the
  retest scan to detect reproduction, the RoE must allow source scan; `run_scan` will
  rediscover existing finding (dedup) and validate it only if the verifier confirms
  it. Ensure status handling matches: after retest on unfixed copy, finding may be
  VALIDATED via new run's verifier transition (existing finding status
  RETEST_REQUIRED -> Verifier transitions DRAFT? Verifier scans DRAFT/TRIAGE findings
  only). Retest worker itself re-scans or checks new findings for same dedup key;
  design carefully and test.

## 8. Reasoning: providers, gateway, specialists, memory, graph

### 8.1 `aegis/providers.py`

- HTTP providers using `urllib.request`, no dependencies, strict timeouts (default
  30 s), TLS verification on. API keys come from explicit constructor args or env
  at call time; never logged, stored, returned, or included in errors.
- `class ProviderError(Exception)` with `.code` and safe message (no secrets).
- `OpenAICompatibleProvider(name="openai", *, model, api_key, base_url="https://api.openai.com/v1",
  timeout=30.0, opener=None)`: POST `{base_url}/chat/completions` with
  `Authorization: Bearer`, JSON `{"model", "messages", "max_tokens"}`; returns
  `choices[0].message.content` string; raises ProviderError on non-2xx/timeout/bad
  JSON/missing field. `opener` injectable for tests.
- `AnthropicProvider(name="anthropic", *, model, api_key, base_url="https://api.anthropic.com",
  timeout=30.0, opener=None)`: POST `/v1/messages` with `x-api-key`,
  `anthropic-version: 2023-06-01`; system messages passed as `system`; returns joined
  text blocks.
- `OllamaProvider(name="ollama", *, model, base_url="http://127.0.0.1:11434",
  timeout=30.0, opener=None)`: POST `/api/chat` `{model, messages, stream: false}`;
  returns `message.content`. Base URL must be http(s); loopback default.
- `FakeProvider` is not needed here (tests define their own), but include a tiny
  `StaticProvider` for tests if useful.
- Request redaction helper: `build_messages(...)`? Gateway enforces redaction before
  calling provider: each message content passes `redact_text`; if the RoE's
  `external_model_content` is `"none"` the gateway refuses external providers.
- Providers never see `aegis` tool credentials; only messages.

### 8.2 `aegis/gateway.py` (backward compatible)

- Keep `ProviderUnavailable`, `Provider`, `ModelGateway(tier_map, providers,
  max_failures=2)`, `complete`, usage, circuit breaker, existing tests.
- Add optional kwargs (all defaulted): `cost_per_1k_tokens: dict[str, float] | None`,
  `max_tokens_total: int | None`, `max_cost_usd: float | None`, `audit: Callable[[dict], None] | None`,
  `redact: bool = True`, `allow_unredacted: bool = False`, `now_fn=None`.
- `complete(tier, messages, *, max_tokens=1024, model=None)`:
  - Copy messages; when `redact` and not `allow_unredacted`, redact each content
    with `redact_text` (never mutate caller list).
  - Enforce cumulative token/cost caps before and after calls; over cap ->
    `ProviderUnavailable("BUDGET_EXCEEDED")`.
  - Tier map values may be provider names or `"provider:model"` pins; pass `model`
    only if provider has `model` attribute? Keep simple: tier map names; optional
    `model` argument forwarded when provider.complete accepts it (try/except
    TypeError fallback to old call? Better define protocol optional `complete(..., model=None)`;
    call with model only when provided).
  - Usage entry adds `cost_usd`, `model`, `redacted: bool`; existing keys stay.
  - Call `audit` with redacted metadata (`tier`, `provider`, `attempts`,
    `tokens_estimated`, `cost_usd`, `ok`, `error`) — never message contents or keys.
  - `tokens_used`, `cost_usd` properties; `reset_breakers()` optional.
- Tiered routing default config helper: `gateway_from_env(env=None)` reads
  `AEGIS_PROVIDER_HIGH/MID/LOW` (comma-separated `provider[:model]` or names),
  `OPENAI_API_KEY`, `OPENAI_MODEL`, `OPENAI_BASE_URL`, `ANTHROPIC_API_KEY`,
  `ANTHROPIC_MODEL`, `OLLAMA_MODEL`, `OLLAMA_HOST`; returns `ModelGateway | None`
  honestly (None if nothing configured); no network on construction.

### 8.3 `aegis/specialists.py`

- LLM-backed specialists are optional and never required by built-in agents.
- `class SpecialistError(Exception)` with `.code`.
- `PlanSpecialist(gateway, tier="mid")`: `opl(audit)` / `plan(inputs, ...)` returns a
  list of proposed objectives validated against a strict JSON schema (`{objectives:
  [{title, description, role, tool_allowlist?}]}`). Roles limited to
  recon/code_audit/web_test/verify; tools limited to registry names and intersected
  with RoE allowlist; **never** persisted as authoritative objectives unless the
  caller (operator path) explicitly adopts them; proposals cannot expand scope,
  approvals or risk.
- `TriageSpecialist(gateway, tier="low")`: `explain(finding)` returns
  `{summary, remediation_suggestion, confidence}`; output is untrusted text,
  escaped/redacted, never changes finding status/severity/proof.
- `PatchSpecialist(gateway, tier="high")`: `propose(finding, source_excerpt)` returns
  `{root_cause, diff}`; diff is only a proposal handed to RemediationWorker's
  constraint checks; invalid diffs are rejected. Optional; no test requires an LLM.
- Prompt-injection guard: untrusted content is wrapped in fenced delimiters with
  instructions to treat it as data; outputs validated (JSON-only parsing, max sizes,
  depth caps), reject unknown keys; all outputs redacted.
- Tests: fake loopback HTTP provider server (start `ThreadingHTTPServer` in test),
  gateway routing/fallback/circuit/audit, specialist schema rejection of scope
  escalation / bad JSON / oversized output, no secrets in prompts/audit.

### 8.4 `aegis/memory.py` (semantic memory + pgvector)

- `MemoryStore(store=None, *, embedder=None)` or interface `add(...)`,
  `search(...)`, `delete(...)`, `list(tenant_id, engagement_id=None)`.
  Two backends:
  1. `SQLiteMemoryStore(store)` default: documents collection `memories` (no new
     dependencies). `add(*, tenant_id, engagement_id, kind, content, metadata=None,
     source_run_id=None, actor="system") -> dict`: content redacted with
     `redact_text`; refuses empty/oversized (> 32 KB) content; computes a
     deterministic 64-dimension embedding via hashed token buckets (explainable,
     no external model); stores `{memory_id, tenant_id, engagement_id, kind,
     content, metadata (redacted), embedding, source_run_id, created_at,
     validity: "active"}`; appends event `memory.created`. `search(*, tenant_id,
     engagement_id=None, query, top_k=5, kinds=None)`: requires non-empty tenant;
     filters strict tenant + optional engagement; cosine similarity; returns
     `{memory_id, content, score, kind, source_run_id, metadata}`; records
     `memory.retrieved`. Memory is never authoritative: no code path may create
     approvals/assets/findings from memories; tests assert tenant isolation and that
     redaction removes secrets.
  2. `PgVectorMemoryStore` (in `aegis/memory.py` or imported lazily): uses
     `psycopg` if installed; table `memories` from `migrations/0001_init.sql`
     (`embedding vector(64)`); parameterized SQL; strict tenant filter in SQL;
     `<=>` cosine distance; same API. Raises `MemoryError_`/`RuntimeError
     ("PSYCOPG_REQUIRED")` if psycopg missing. Test against `pgserver` when
     available (skip otherwise), including tenant isolation and cosine ordering.
- Optional `summarize_chain(events, *, max_events=20)` helper producing a bounded
  summary dict with event ids and token estimate; summaries link to source events
  and cannot create state. Keep small.

### 8.5 `aegis/graph.py`

- `GraphRepository(store)`: `build(engagement_id, tenant_id=None)` returns
  `{"nodes": [...], "edges": [...]}` deterministic sorted:
  nodes `engagement:<id>`, `asset:<identifier>`, `objective:<id>`, `run:<id>`,
  `finding:<id>`, `action:<id>`, `evidence?` (optional, skip huge),
  `remediation:<id>`; edges `HAS_ASSET`, `HAS_RUN`, `HAS_OBJECTIVE`,
  `RUN_DISCOVERED`, `VALIDATED_BY`, `REMEDIATED_BY`, `RETESTED_BY`, `USED_ACTION`,
  `AFFECTS`. Labels exclude secrets. `export_cypher(engagement_id, tenant_id=None) ->
  {"statements": [{"statement": "MERGE ...", "parameters": {...}}]}` parameterized
  statements only (no string interpolation of data). Tests with fixture store.
- `Neo4jSync(url, *, username=None, password=None, database="neo4j",
  timeout=10.0, opener=None)`: `push(graph) -> dict` uses HTTP transactional endpoint
  `/db/{database}/tx/commit` with the Cypher statements; HTTP basic auth only if
  credentials given; https required for non-loopback URLs (`GRAPH_TLS_REQUIRED`);
  disabled unless explicitly constructed; errors sanitized (no password). Fake
  HTTP server tests. State in docs: adapter tested against a mock, not a real Neo4j
  server.

## 9. Data: PostgreSQL store, outbox, migrations

### 9.1 `migrations/0001_init.sql`

Idempotent (`CREATE TABLE IF NOT EXISTS`, `CREATE EXTENSION IF NOT EXISTS vector`):
- `schema_migrations(version text primary key, applied_at timestamptz not null default now())`
- `documents(collection text not null, obj_id text not null, tenant_id text not null default '', engagement_id text not null default '', json jsonb not null, updated_at timestamptz not null default now(), primary key (collection, obj_id))`
  plus index `(collection, tenant_id, engagement_id)`.
- `events(seq bigserial primary key, event_id text unique not null, tenant_id text not null default '', engagement_id text not null default '', type text not null, occurred_at timestamptz not null, json jsonb not null)`.
- `outbox(seq bigserial primary key, event_id text unique not null, topic text not null default 'events', payload jsonb not null, created_at timestamptz not null default now(), published_at timestamptz, attempts int not null default 0)`.
- Trigger `events_outbox` AFTER INSERT ON events inserts into outbox (payload = event json) and calls `pg_notify('aegis_events', NEW.event_id)`; trigger `events_immutable` BEFORE UPDATE OR DELETE raises. Trigger `decisions_immutable` on documents when `collection='decisions'` (UPDATE/DELETE raise).
- `jobs(job_id text primary key, kind text not null, tenant_id text, engagement_id text, payload jsonb not null, status text not null default 'QUEUED' check (status in ('QUEUED','RUNNING','DONE','FAILED','CANCELLED')), worker_id text, attempts int not null default 0, created_at timestamptz not null default now(), started_at timestamptz, finished_at timestamptz, error text)`.
- `users(user_id text primary key, username text unique not null, role text not null check (role in ('admin','operator','approver','viewer')), password_hash text not null, created_at timestamptz not null default now(), disabled boolean not null default false)`.
- `sessions(token_hash text primary key, user_id text not null references users(user_id), created_at timestamptz not null default now(), expires_at timestamptz not null, revoked_at timestamptz)`.
- `api_tokens(token_hash text primary key, user_id text not null references users(user_id), name text not null, scopes text[] not null default '{}', created_at timestamptz not null default now(), expires_at timestamptz, revoked_at timestamptz)`.
- `memories(memory_id text primary key, tenant_id text not null, engagement_id text not null default '', kind text not null, content text not null, metadata jsonb not null default '{}', embedding vector(64), source_run_id text, created_at timestamptz not null default now())`; index `(tenant_id, engagement_id)`.
- `graph_nodes`/`graph_edges` optional; skip (Neo4j/graph JSON in documents).

### 9.2 `aegis/pgstore.py`

- `class StoreUnavailable(RuntimeError)` with `.code`.
- `PostgresStore(dsn, *, connect_kwargs=None)`:
  - Lazy `import psycopg`; missing -> `StoreUnavailable("PSYCOPG_REQUIRED")`.
  - Ensures schema by applying `migrations/0001_init.sql` (once per process; track in
    `schema_migrations`; tolerate concurrent `CREATE ... IF NOT EXISTS`).
  - Implements the same methods as `aegis.store.Store` used anywhere:
    `put(collection, obj_id, data, *, tenant_id="", engagement_id="")`,
    `get(collection, obj_id)`, `delete(collection, obj_id)` (raises on `decisions`),
    `list(collection, *, tenant_id=None, engagement_id=None, predicate=None)`
    (ordered by insertion — use `ctid`? add `seq bigserial`? Simpler order by
    `updated_at, obj_id` may not preserve exact insertion; tests for store rely on
    insertion order. Add `seq bigserial` column to `documents` in migration and order
    by `seq`; docs table PK stays (collection,obj_id)), `append_event(event)`
    (returns None; event dict from RunEvent or dict), `events(engagement_id=None,
    type=None)` ordered by seq, `record_decision(decision, *, action, trace_id="")`
    (insert decision doc in `documents` collection `decisions`, append
    `action.decision.recorded` event), `load_budget(engagement_id)`,
    `save_budget(engagement_id, budget)`, `close()`, context manager.
  - `consume_approval(approval_id, consumed_at) -> dict | None`: single atomic
    `UPDATE documents SET json = jsonb_set(json, '{consumed_at}', to_jsonb(%s::text)), updated_at = now() WHERE collection='approvals' AND obj_id=%s AND json->>'consumed_at' IS NULL RETURNING json`; returns stored approval dict or None. Used via `getattr(store, "consume_approval", None)` (broker change: orchestrator/Delivery may patch broker; keep method available).
  - `enqueue_job(kind, payload, *, tenant_id=None, engagement_id=None) -> dict`;
    `claim_job(worker_id) -> dict | None` (`UPDATE ... WHERE job_id = (SELECT job_id FROM jobs WHERE status='QUEUED' ... FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING ...`); `finish_job(job_id, status, error=None) -> None`.
  - `outbox_events(limit=100, *, unpublished_only=True) -> list[dict]`; `mark_outbox_published(seq) -> None`.
  - Thread-safe: use a connection per thread or a lock; tests are single-threaded
    plus simple concurrency test for `consume_approval` (two connections, one wins).
- Tests (`tests/pg_support.py` helper starts `pgserver.get_server(tempdir)` if
  importable; `pg_dsn()` returns DSN or None; tests skip when None): CRUD/list order,
  events/outbox transactional insert, immutability triggers, decision immutability,
  budget round-trip, approval conditional consume, job claim with `SKIP LOCKED`,
  store parity smoke (broker/policy flow with PostgresStore if feasible). Run with
  `.tools/venv/bin/python -m unittest tests.test_pgstore -v`.

### 9.3 `aegis/outbox.py`

- Works with both Store (SQLite) and PostgresStore:
  - SQLite helper: `ensure_outbox_table(store)`? Store has no outbox table; keep
    SQLite outbox in documents? Simpler: `OutboxRelay(store)` uses `events` when
    store has no `outbox_events`; for Postgres uses `outbox_events` +
    `mark_outbox_published`; `pending(limit=100)` and `ack(seq)`.
  - `EventBus`: in-process pub/sub for tests with `subscribe() -> queue.Queue`,
    `publish(event)`; `pump(relay)` moves pending events to subscribers and acks
    after publish (at-least-once; subscriber dedups by event_id). No threads required;
    caller pumps. Tests: event appended via store appears once, dedup by consumer,
    ack only after publish, failure leaves event for retry.

## 10. Go control plane, Python worker, OpenAPI

### 10.1 `controlplane/` (Go 1.23, module `aegis-controlplane`)

- Dependencies: `github.com/jackc/pgx/v5` (pgxpool) and `golang.org/x/crypto`
  (scrypt) and `github.com/graphql-go/graphql` if used. `go.sum` committed.
- Layout: `cmd/aegis-controlplane/main.go`, `internal/api`, `internal/store`,
  `internal/auth`, `internal/sse`, `internal/graphql`, tests `_test.go`.
- Config from env: `AEGIS_DATABASE_URL` (required), `AEGIS_LISTEN_ADDR`
  (default `127.0.0.1:8080`), `AEGIS_CONSOLE_DIR` (default `../console/dist`),
  `AEGIS_RUNS_DIR` (default `./runs`), `AEGIS_BOOTSTRAP_ADMIN_USER` and
  `AEGIS_BOOTSTRAP_ADMIN_PASSWORD` (optional; create admin only when users table is
  empty; never log the password), `AEGIS_INSECURE_HTTP=1` only for loopback dev,
  `AEGIS_OTEL_ENDPOINT` optional (may be omitted from first build; document).
- Auth:
  - Passwords hashed with scrypt (`golang.org/x/crypto/scrypt`, random 16-byte salt,
    N=32768? choose N=16384, r=8, p=1; store `scrypt$N$r$p$salt$hash` base64). Min
    password length 12 for new users.
  - `POST /api/v1/auth/login` -> opaque 32-byte token (returned once, stored as
    sha256 hex in `sessions` with 12 h expiry; cookie optional not required),
    `POST /api/v1/auth/logout` revokes, `GET /api/v1/me`.
  - API tokens (`POST /api/v1/tokens` admin/self) `aegis_...`, stored hashed,
    scoped subsets of roles; `DELETE /api/v1/tokens/{id}`.
  - RBAC middleware on every `/api/v1` route: `viewer` read-only; `operator` can
    enqueue runs/pause/cancel/remediate/retest; `approver` can request approvals and
    resolve findings; `admin` manages users/tokens. Deny by default, 401/403 JSON
    errors, tenant filter from user's tenant claim? Users table has no tenant column;
    keep single-tenant default (`default`) with tenant query param validated against
    user's allowed tenant? Add `tenant_id text not null default 'default'` to users
    and sessions? Simpler: single tenant `default` in control plane; all queries use
    `tenant_id='default'` unless API token scoped to specific tenant. Document.
  - Rate limit login attempts (in-memory, e.g., 5/min per username+IP). No secrets in
    logs. Security headers (CSP, X-Content-Type-Options, frame deny) for console.
- Store: read/write the same schema as `migrations/0001_init.sql`. Endpoints:
  - `GET /healthz` (200), `GET /readyz` (DB ping), `GET /metrics` (Prometheus text:
    `aegis_runs_total`, `aegis_findings_by_status{status}`, `aegis_actions_total`,
    `aegis_denials_total`, `aegis_queue_depth`, `aegis_outbox_lag_seconds`,
    `aegis_http_requests_total{method,code}`).
  - `GET /api/v1/engagements`, `GET /api/v1/engagements/{id}` (doc + runs + counts),
    `GET /api/v1/engagements/{id}/graph` (nodes/edges built from documents; can call
    Python CLI? Implement equivalent SQL/JSON builder in Go with the same node/edge
    shapes as `GraphRepository`), `GET /api/v1/engagements/{id}/coverage`.
  - `GET /api/v1/runs?engagement_id=`, `POST /api/v1/runs` body
    `{roe: {...}, source_asset?, source_root?, target_url?, fail_on?, engagement_name?,
    out_dir?}` -> validate shape, enqueue job kind `run` with payload, return 202
    `{job_id, run_id?}`; `GET /api/v1/runs/{id}`; `POST /api/v1/runs/{id}/pause|resume|cancel`
    (pause/cancel write/request a control file in `AEGIS_RUNS_DIR/<run_id>/control`
    or enqueue job `control`? Worker polls `FileRunControl` file; Go writes
    `{action:"pause"|"cancel", requested_at, requested_by}` atomically to
    `<runs_dir>/<run_id>/.control.json` and also, for resume, removes pause file or
    enqueues; define exact convention: file `<out_dir>/.control.json` with
    `{"state": "pause"|"cancel"|"run"}`; runner polls; Go writes it. Resume of paused
    run: `POST .../resume` enqueues job kind `resume` with original run payload and
    `run_id`; worker calls run_scan with same run_id/out_dir).
  - `GET /api/v1/findings?engagement_id=&run_id=&status=&severity=&limit=&offset=`
    (paginated `{items, total, limit, offset}`), `GET /api/v1/findings/{id}`,
    `POST /api/v1/findings/{id}/transition` body `{to_status, reason, actor?}` ->
    enqueue job `finding_transition` (approver/operator) referencing finding + target
    status; validate legal edge in Go against `ALLOWED_TRANSITIONS` too, return 202
    (actual transition by worker through FindingService to enforce evidence rules).
    `POST /api/v1/findings/{id}/remediate` (operator) -> job `remediate`;
    `POST /api/v1/findings/{id}/retest` (operator) -> job `retest`;
    `GET /api/v1/remediations?finding_id=` and `GET /api/v1/remediations/{id}`.
  - Actions/approvals: `GET /api/v1/actions?engagement_id=&status=`; `GET
    /api/v1/approvals?engagement_id=`; `POST /api/v1/actions/{id}/approve` (approver)
    body `{strength:"standard"|"strong", ttl_seconds<=3600}` -> job `approve_action`;
    the worker signs the approval with the operator key (control plane never holds the
    key). Response 202 `{job_id}`.
  - `GET /api/v1/events?engagement_id=&type=&after_seq=&limit=` (from events table).
  - SSE: `GET /api/v1/events/stream?engagement_id=&token=<session token>` (also
    accepts `Authorization: Bearer`; token query allowed only for SSE). Sends
    `id: <seq>`, `event: <type>`, `data: <event json>`; supports `Last-Event-ID`
    replay from `events` and live notifications via `LISTEN aegis_events` + polling
    fallback (1 s). Heartbeat comment every 15 s. Tenant/engagement filtering. On
    disconnect stop. Auth required (401 before stream).
  - `POST /api/v1/graphql` (read-only) with queries: `engagement(id)`, `findings(
    engagementId, status, severity)`, `runs(engagementId)`, `graph(engagementId)`
    returning nodes/edges, `summary(engagementId)` counts. Depth limit 10, max query
    bytes 32 KB, auth/RBAC same as REST. No mutations.
  - Static console: serve `AEGIS_CONSOLE_DIR` at `/` (index.html fallback for
    non-/api routes), correct content types, CSP header without unsafe-eval for prod
    build; if dir missing return JSON 503 on `/` (honest).
  - JSON errors `{"error": {"code", "message"}}`; request IDs; structured logs to
    stderr (redact Authorization/token/password); recover middleware -> 500 without
    crashing; body size limits (1 MB), timeouts, read/write headers.
- Python worker `aegis/worker.py` (CLI `python3 -m aegis worker --dsn ... --key ...
  --out-root ... [--once] [--worker-id]`; Delivery adds CLI wiring if needed but
  Control plane owns worker arg parsing in `aegis/worker.py` `main`):
  - Connects `PostgresStore(dsn)`, uses `load_signing_key(key_path)` (and optional
    `--encrypt-evidence`), claims jobs, executes:
    - `run`: `run_scan(roe=RoE.from_dict(payload["roe"]), signing_key=key,
      store=pgstore, store_path=None (when implemented by Delivery; fallback:
      sqlite store in out_dir), out_dir=..., ...)`; records job result and appends
      event `job.completed`/`job.failed`. The worker must work with the v0.1
      `run_scan` signature until Delivery adds `store` support; write code that
      tries the new kwargs and fails the job with a clear error if unsupported.
    - `resume`: same with `run_id` and `out_dir` from payload.
    - `finding_transition`: loads finding via `FindingService(pgstore,
      EvidenceStore(pgstore_evidence_root))`; evidence store root = `out_root/
      evidence-store` shared? Delivery will define `--evidence-root`; use
      `out_root/evidence-store` by default; transitions.
    - `approve_action`: loads action from store, verifies engagement/tenant, calls
      `broker.create_approval(action, approved_by=user, strength=..., expires_in_
      seconds=...)`? Creating a broker needs RoE; store RoE doc in documents
      collection `roes`? Runner stores roe? Check; worker can build broker with roe
      from action's engagement `roes` collection (ensure runner stores ROE under
      collection `roes` obj_id engagement_id; verify; else job fails honestly).
    - `remediate`: call `RemediationWorker.generate/publish` using payload source_root
      (local path on worker host); `retest`: call `RetestWorker.retest`.
  - `tests/test_worker.py`: argument parsing, job dispatch with mocked store and
    RunControl, no network; Postgres-backed test optional via pg_support.
- `schemas/openapi.yaml`: OpenAPI 3.1 for all endpoints above (schemas for errors,
  auth, findings, runs, graph, SSE described). Keep valid YAML (test with a YAML
  parser if available, else a structural check).

## 11. Delivery: CLI, runner, reports, watch, baseline, skills, MCP, telemetry

### 11.1 `aegis/runner.py`

- Keep existing signature and behavior. Add optional keyword params at end:
  `store: Any | None = None`, `encrypt_evidence: bool = False`,
  `baseline: dict | None = None`, `telemetry: Any | None = None`,
  `control_file: str | Path | None = None` (or `FileRunControl` passed as `control`).
- signing_key accepts `bytes | SigningKey | None`.
- If `store` is provided, use it (PostgresStore or Store) and do not open
  `store_path`; `store_path` may be None. Close only stores the runner opened.
- `encrypt_evidence=True`: evidence store uses
  `cipher_key=derive_key(coerced_key.material, "aegis-evidence-v1")`; run manifest
  records `"encryption": "chacha20-poly1305"` and `"limitations"` keeps honest notes.
  Evidence bundle export/verify must work with that key.
- Baseline: when `baseline` dict is provided, `report.build_sarif(..., baseline=...)`
  marks suppressed results (same dedup key, not counted in `counts`, excluded from
  fail-on). Manifest includes `baseline: {"applied": n, "suppressed": [...],
  "suppressed_finding_ids": [...]}`. Exit `EXIT_FINDINGS` only for unsuppressed
  confirmed findings >= fail_on.
- `FileRunControl` in `aegis/runner.py` (or `aegis/control.py`): `__init__(path)`,
  `check()` reads JSON `{"state": "pause"|"cancel"|"run"}` (missing file -> "run";
  invalid -> "run" with fail-closed? A corrupt control file should not silently
  cancel; document). `pause()/resume()/cancel()` write atomically (0600) with
  `requested_at`. Runner checks control at the same points as RunControl. CLI
  `pause`/`cancel` write to `<out>/.control.json` (default) and `run` accepts
  `--control-file`; resume via `run --run-id ... --resume`? Existing resume is
  re-running with same run-id; for paused state, `run` with same `--run-id` and
  `--out` (no extra flag needed; existing behavior) and control file state "run".
  `pause` CLI: `python3 -m aegis pause --run-id ID --out DIR`; `cancel`:
  `python3 -m aegis cancel --run-id ID --out DIR [--store DB]`. Cancel before the
  next control checkpoint; if run already finished, exit 0 with `already_finished`.
- Telemetry: optional spans around phases/actions (`run`, `agent`, `action`,
  `tool`); no secrets; no-op when none.
- Limitations list updated honestly: OS sandbox applies to R2/R3 tools; R0/R1
  in-process; proof max REPRODUCED in default scan, IMPACT_DEMONSTRATED only via
  explicit R3 proof; host scope only; encryption optional; etc. Ensure existing
  tests asserting limitations substrings still pass (check tests before changing
  text; keep existing entries and append).

### 11.2 `aegis/cli.py`

- Keep all existing commands and JSON output/exit codes. Add:
  - `scope init --key-scheme hmac-sha256|ed25519` (default ed25519 for new keys;
    existing tests without the flag expect HMAC? Check: `scope init` creates key and
    later sign/verify. If default changes to ed25519, existing tests get ed25519 key
    file and keep working via load_signing_key; but `_load_key_file` currently
    `load_key` (hex) -> must use `load_signing_key` everywhere and pass SigningKey.
    Tests may call `load_key` on generated key and expect bytes; check tests. To
    minimize breakage: default key scheme for `scope init` is `ed25519`; `--key-scheme
    hmac-sha256` keeps old; `scope approve/revoke/validate/run/approve/evidence`
    auto-detect via `load_signing_key`. Update tests only if they directly call
    `load_key` on a key file created by CLI (`test_cli.py` might). Requirement: do
    not weaken tests; adapt test setup if needed? Prefer keeping default HMAC if tests
    rely on it, and document `--key-scheme ed25519`. Decision: **default ed25519**,
    and keep `load_key` for HMAC files; fix any existing test that assumes hex key
    from CLI init by reading with `load_signing_key` or passing `--key-scheme
    hmac-sha256`? Can't edit tests owned by nobody? Delivery owns cli tests
    `test_cli.py` is existing; allowed only if necessary, additive changes. Check
    test_cli to see. Alternatively default HMAC to guarantee no breakage and add
    `--key-scheme ed25519`; user asked Ed25519 signing feature, not default. But
    reviewers may flag "still defaults to HMAC". I lean default ed25519 with test
    fixes; verify test_cli expectations first.
  - `approve` uses `load_signing_key`.
  - `evidence verify --bundle DIR [--key K] [--cipher-key-hex?]`: `--key` loads
    signing key; if evidence encrypted the key derives cipher key (`derive_key(...,
    "aegis-evidence-v1")`) or `--encrypt-key-file`; pass `cipher_key` to
    verify_bundle. `evidence decrypt`/`export`? Provide `--decrypt-to DIR` optional
    (writes plaintext with 0600 for reviewer; warn).
  - `run` flags: `--key` accepts HMAC/Ed25519; `--encrypt-evidence`;
    `--baseline FILE`; `--control-file PATH`; `--store` optional; `--store-dsn DSN`
    (Postgres, optional import); `--telemetry-endpoint URL` (or env
    `OTEL_EXPORTER_OTLP_ENDPOINT`); `--resume` not needed (same run id resumes);
    `--gateway` optional `--llm-specialists`? Keep scan deterministic; LLM specialists
    only via `aegis plan --llm`? Add `plan` command: generates OPPLAN proposals with
    PlanSpecialist when provider env configured; prints proposals, never persists
    without `--adopt`? Keep minimal: `aegis plan --roe ... --key ... [--source-asset
    --url]` deterministic OPPLAN output (existing runner builds objectives) and
    optional `--llm` proposal.
  - `pause --run-id ... --out DIR`, `cancel --run-id ... --out DIR`.
  - `remediate --roe ... --key ... --store DB --out DIR --finding-id ID
    --source-asset A --source-root DIR [--publish local|github] [--repo owner/name]
    [--base-branch main] [--key-scheme?]`: loads finding, runs generate; transitions
    to FIX_READY are done by worker; if `--publish`, calls publish; for `local` forge
    writes branch/PR body under out dir; for `github`, token from env
    `AEGIS_GITHUB_TOKEN` (never flag; never printed); prints JSON; exit 0 on
    verified/published, 2? Use exit 0 if VERIFIED or PUBLISHED, 5 for unsupported
    rule/invalid input? Define: 0 success, 5 unsupported/rejected input, 6 not
    verified/unsupported, 1 infra. Document in README.
  - `retest --roe ... --key ... --store DB --out DIR --finding-id ID --source-asset A
    --source-root CLEAN_DIR [--url URL] [--run-id ID]`: runs RetestWorker; prints
    JSON with outcome; exit 0 for FIXED/STILL_REPRODUCIBLE/CANNOT_CONFIRM? Use 0 if
    completed (outcome reported), 3 policy, 5 invalid, 1 infra. Document.
  - `prove prepare|execute --roe ... --key ... --store DB --finding-id ...`:
    prepare prints actions + hashes; execute runs ProofRunner; exit 0 proved, 6
    pending approval/not proved, 5 invalid, 3 policy.
  - `watch --roe ... --key ... --out DIR --source-asset A --source-root DIR [--url
    URL] [--interval 5] [--max-cycles N]`: loop: run scan, print JSON line per cycle,
    poll source digest + URL status, run again on change with new run_id; Ctrl+C
    exits cleanly. Tests use `WatchLoop` in `aegis/watch.py` directly and CLI with
    `--max-cycles 1`.
  - `baseline create --findings FILE --out FILE [--engagement-id] [--key K]`:
    include only findings with status FALSE_POSITIVE or ACCEPTED_RISK and non-empty
    dedup_key; refuse others with error listing them; optional signature.
    `baseline verify --file FILE [--key K]`.
  - `skill sign --dir DIR --key PRIVATE_KEY_FILE --out DIR?`; `skill verify --dir
    DIR --trust-key PUBKEY_FILE|--trust-file FILE`; `skill load --dir DIR ...`?
    `aegis skills verify --dir skills/aegis-baseline --trust-key publisher.pub`.
    Sign the manifest and write `skill.sig`? Design: `skill.json` has files hashes
    and metadata; signature file `skill.sig` containing `ed25519:<hex>` over
    canonical JSON of manifest; loader requires `skill.sig` + trusted publisher key
    (publisher's Ed25519 public key hex in manifest `publisher_public_key`, and trust
    file lists allowed publisher keys). `skills/aegis-baseline/` example signed with
    a test publisher key? Don't commit private keys. Example pack can be signed with
    a documented demo publisher seed? Never commit keys. Instead include unsigned
    template in `skills/examples/aegis-baseline/` and a script/test that generates
    keys and signs temp copy; tests cover signing/loading. Trust store example in
    `skills/trusted_keys.json` empty list with docs. Reviewer may want a signed pack
    in repo; generate a clearly-labeled test-only publisher key? Keys in repo are
    bad even test ones; keep generator script `scripts/make_skill.py` or test
    fixture generated at runtime. Document.
  - `mcp serve --roe ... --key ... --store DB --source-asset A --source-root DIR
    [--url URL] [--allow-tools ...]`; reads JSON-RPC lines on stdin; writes on
    stdout; logs stderr only.
  - `worker --dsn ... --key ... --out-root ... [--once]` (delegates to
    `aegis.worker.main`).
  - `view`: unchanged (maybe add no auth changes).
  - `telemetry`? env only.
- `_load_key_file` must accept both HMAC and Ed25519; sign functions pass
  SigningKey. `scope validate` etc. keep JSON output fields.

### 11.3 `aegis/baseline.py`

- `create_baseline(findings_doc, *, engagement_id=None) -> dict`: accepts
  findings.json (`findings` list) or list; entries only for `FALSE_POSITIVE` /
  `ACCEPTED_RISK` with non-empty `dedup_key`; other statuses in the input are skipped
  (not errors) unless `strict=True`; output `{"schema_version": "1.0",
  "engagement_id", "created_at", "entries": [{"dedup_key", "finding_id", "status",
  "reason"}]}`. Unknown/duplicate dedup keys rejected. Optional signature helpers:
  `sign_baseline(baseline, key)` adds `signature` over canonical without signature;
  `verify_baseline(baseline, key) -> bool`. `baseline_from_sarif(sarif_doc)` accepts
  SARIF results that already carry `suppressions` with kind external and a
  `partialFingerprints.aegisDedupKey`, converting them into entries (only previously
  suppressed); never title matching.
- `apply_baseline_to_sarif(sarif, baseline) -> tuple[sarif, dict]`: for each result
  whose `partialFingerprints.aegisDedupKey` matches an entry, add/merge
  `suppressions: [{"kind": "external", "status": "accepted", "justification":
  "Baselined: <status> (finding <id>)", "baselineEntry": {...}}]`; returns summary
  `{"suppressed": n, "suppressed_dedup_keys": [...], "applied": [...]}`. Does not
  touch non-matching results. `aegis/report.py` `build_sarif` gets optional
  `baseline=None` and returns suppressed results included with `suppressions`;
  counts elsewhere exclude suppressed; add helper `suppressed_keys(results)`.
- Tests: no title matching, messy input, signed baseline tamper, SARIF suppression
  shape, runner exit code with baseline.

### 11.4 `aegis/watch.py`

- `source_state(root) -> str` digest (reuse runner's `_source_digest` or implement
  with same skip rules), `WatchLoop(run_once, *, state_fn, interval=5.0, max_cycles=
  None, sleep=time.sleep, now_fn=None)`; `run()` yields dicts per cycle
  (`{"cycle": n, "changed": bool, "result": ...}`) and stops after max_cycles; initial
  cycle always runs; subsequent only when state changes; catches exceptions from
  run_once as cycle error (never crashes loop). Tests with fake state list and sleep
  no-op. CLI uses real sleep and prints one JSON line per cycle.

### 11.5 `aegis/skills.py`

- `SkillError(Exception)` code; `SkillPack` dataclass (`name, version,
  compatibility, publisher, publisher_public_key, description, methodology,
  patterns, files, root, signature_verified`).
- Manifest `skill.json` fields (strict, unknown keys rejected):
  `schema_version` ("1.0"), `name` (`^[a-z0-9][a-z0-9-]{1,63}$`), `version`
  (semver), `description`, `publisher`, `publisher_public_key` (64 hex Ed25519),
  `compatibility` (`{"aegis_min_version": "0.1.0", "allowed_tools": [names subset of
  registry]}`), `files` (`{relative_path: sha256}` covering every file except
  `skill.json` and `skill.sig`), `entrypoints` optional, `regression_fixtures` list
  of relative paths. Forbidden/unknown keys -> reject.
- `sign_skill(dir, private_key: SigningKey | path)`: verifies manifest files hashes
  (no missing/extra files, no path traversal/symlinks), signs canonical JSON of
  manifest (without `skill.sig`) with Ed25519 only (HMAC rejected), writes
  `skill.sig` mode 0644.
- `load_skill(dir, *, trusted_keys: list[bytes] | set[str] | None, aegis_version=None,
  registry=None, roe=None) -> SkillPack`: path containment, symlink rejection, file
  hash checks, signature verify with a trusted Ed25519 public key equal to
  `publisher_public_key` (if trusted_keys given and key not trusted ->
  `SKILL_UNTRUSTED_PUBLISHER`), compatibility version check against `aegis.__version__`
  (`SKILL_INCOMPATIBLE`), allowed_tools intersected with available registry tools;
  skill may not list tools with risk R4; text content scanned/redacted for display;
  skill cannot modify RoE/scope/approvals (it has no code execution; loader never
  imports files; patterns are data only). Event `skill.loaded` only if store/actor
  passed? Keep loader pure; optional `store` records event.
- `skills/examples/aegis-baseline/` example pack: `skill.json` (unsigned template?),
  `methodology.md`, `patterns/headers.json`, `fixtures/README.md`. To be loadable,
  `scripts/sign_example_skill.py` signs a copy with a test key; docs explain.
- Tests: sign/verify/tamper/missing file/extra file/symlink/unknown field/forbidden
  field/bad version/untrusted publisher/wrong signature/no code execution.

### 11.6 `aegis/mcp.py`

- JSON-RPC 2.0 over newline-delimited stdio; stdlib only.
- Server: `MCPServer(registry, broker_factory, allow_tools, roe, ...)` with
  `handle(request: dict) -> dict | None` (notifications -> None).
  Methods: `initialize` -> `{protocolVersion:"2025-06-18", serverInfo:{name:"aegis",
  version}, capabilities:{tools:{}}}`; `tools/list` -> allowlisted tools only,
  descriptors `{name, description, inputSchema}` (risk tier not exposed? include
  `annotations: {readOnlyHint: tier=="R0"}`); `tools/call` -> validates name in
  allowlist, maps JSON arguments through `Action` with actor `mcp:client`, calls
  `broker.execute`, returns MCP `{content:[{type:"text", text: json redacted}],
  isError: bool}`; policy denies/pending become JSON text with `isError: true` and
  reason codes (never execute directly). Unknown method -> -32601; bad params ->
  -32602; parse error -> -32700. Initialize required before tools? Allow tools after
  initialize only if `require_initialize=True` default. Stdout only JSON-RPC; logs to
  stderr. `serve_stdio()` loop.
- Client: `MCPClient(command: list[str], *, env=None, timeout=5.0)` using subprocess
  pipes; `initialize()`, `list_tools()`, `call_tool(name, arguments)` with request
  ids, timeout/kill, max response bytes 1 MB, no shell. `MCPToolAdapter(client,
  allowed_tools, risk_tier="R3")`: wraps external MCP tools into a registry? Provide
  `call(name, parameters)` returning redacted dict, rejects non-allowlisted names,
  schema check; and `manifests()` returning `ToolManifest` R3 with permissions
  `["mcp.external"]`. Tests with fake server script (e.g., `tests/fake_mcp_server.py`
  or temp script) and fake client; ensure no stdout noise, timeout works, secrets
  redacted, server tools/call goes through broker and denies without approval.
- CLI wiring in Delivery (`mcp serve`).

### 11.7 `aegis/telemetry.py`

- `Telemetry(endpoint=None, *, service_name="aegis", headers=None, timeout=2.0,
  opener=None, enabled=None)`: no-op when endpoint None or env empty. Endpoint is
  OTLP/HTTP base (`.../v1/traces`, `.../v1/metrics`, `.../v1/logs`).
  - `span(name, *, attributes=None, trace_id=None, parent_span_id=None)` context
    manager yielding span dict `{trace_id, span_id, name, start_time_unix_nano,
    end_time_unix_nano, attributes, status}`; generates 16-byte trace/8-byte span
    ids; `traceparent()` helper; exceptions mark status ERROR but re-raise.
  - `record_metric(name, value, *, unit="1", attributes=None)` accumulates gauge/counter
    points; `flush()` sends OTLP JSON payloads (`resourceSpans`/`resourceMetrics`)
    with `Content-Type: application/json`, Authorization headers if given. Never
    raises to caller (catch network errors, record `export_errors`).
  - Redaction: attribute keys matching secret patterns (`authorization`, `token`,
    `password`, `secret`, `api_key`, `cookie`, `set-cookie`) replaced with
    `[REDACTED]`; string values pass `redact_text` (via a shared helper that avoids
    circular import? telemetry can import redaction). Never export model message
    content or raw evidence; truncate strings 512 chars. Tests: fake loopback HTTP
    collector asserts payload shape, trace/span ids, redaction, no secret values,
    flush failure doesn't raise, no-op mode sends nothing.
- Runner/CLI uses env `OTEL_EXPORTER_OTLP_ENDPOINT`; console/deploy config uses
  collector; docs label OTLP export tested against a fake collector, not a live
  backend.

## 12. React console and deployment

### 12.1 `console/`

- Vite + React + TypeScript (React 18/19, no UI framework required). `npm run build`
  must pass; `npx tsc --noEmit` clean. `.gitignore` node_modules/dist (orchestrator
  adds).
- API: same origin `/api/v1`; bearer token stored in `sessionStorage` (not
  localStorage); login form; logout; role-based UI hides actions for viewer.
- Views (no external chart libs needed; simple accessible SVG/CSS):
  1. Login + current user/role badge.
  2. Dashboard: counters from `/api/v1/engagements`, findings by severity/status,
     runs list, live event ticker via SSE (`EventSource` with token query; reconnect
     with Last-Event-ID), honest empty/error/loading states.
  3. Runs: list + detail (manifest fields, status, exit code, coverage table,
     counts, denied/pending actions, control buttons pause/resume/cancel for
     operator), link to findings.
  4. Findings: filter by engagement/status/severity; detail with status lifecycle
     actions limited by role and legal transitions; remediation button; retest
     button; evidence ids; history timeline.
  5. Approvals/Actions: pending approvals and actions; approve form
     (standard/strong, TTL) for approver role; shows job queued (signing happens in
     the worker).
  6. Agent tree / exploration graph: render `/api/v1/engagements/{id}/graph` as a
     tree/list with accessible labels (engagement → runs → objectives → actions /
     findings → remediation/retest). Use SVG lines or nested lists; no canvas libs.
  7. Coverage & Remediations: coverage ledger table, remediation records with
     status/diff (escaped, in `<pre>`), PR draft info.
  8. GraphQL playground-lite? Not needed; document endpoint.
- Security: React escaping only (no `dangerouslySetInnerHTML`), CSP-compatible build,
  no secrets in logs; all API errors handled; accessible labels/buttons; responsive.
- Tests: `npm run build`; optionally a small `node --test` for pure helper
  (transitions/format) if useful. Provide `console/README.md` short.

### 12.2 `deploy/`

- `deploy/docker/controlplane.Dockerfile` (multi-stage Go build -> distroless/nonroot
  or alpine nonroot, read-only compatible, healthcheck), `worker.Dockerfile` (Python
  3.12-slim, non-root, `pip install psycopg[binary]` optional/adapter), `console.
  Dockerfile` (node build -> nginx unprivileged or copy dist into controlplane),
  `docker-compose.yml` (postgres:16 with pgvector image `pgvector/pgvector:pg16`,
  controlplane, worker, console; secrets via env/file, loopback ports only, health
  checks, read-only where possible, default-deny network? compose internal network).
  Do not test Docker (docker absent); mark unverified in README.
- `deploy/k8s/`: namespace, configmap, secret example (no real values), postgres
  StatefulSet + Service + PVC (note: use external managed Postgres in production),
  controlplane Deployment/Service with probes (`/healthz`, `/readyz`), worker
  Deployment (env `AEGIS_KEY_PATH` from secret; no key in control plane), console
  served by controlplane (no separate service needed) or Deployment, NetworkPolicy
  default-deny + explicit allows, ServiceAccount with no automount token unless
  needed, Pod securityContext `runAsNonRoot: true`, `readOnlyRootFilesystem: true`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, seccomp
  RuntimeDefault, resource requests/limits, emptyDir for /tmp, PVC for runs/evidence,
  Ingress optional with TLS comment. Kustomization `kustomization.yaml`.
- `deploy/observability/`: `otel-collector.yaml` (OTLP receivers, batch, prometheus
  exporter/debug, memory limiter), `grafana-dashboard.json` (panels for runs,
  findings by status/severity, denials, queue depth, outbox lag, failures; valid
  JSON), `prometheus-alerts.yaml` (denials spike, pending approvals, stalled runs,
  outbox lag, error rate, evidence write failures, kill switch). `deploy/README.md`
  with honest "manifests validated structurally; not deployed to a real cluster here".
- `tests/test_deploy_manifests.py` (stdlib): YAML files exist, parse (simple checks
  or use `yaml` if installed; do not crash when PyYAML absent — can implement a
  minimal required-key check), required security fields present (non-root, drop ALL
  caps, readOnlyRootFilesystem, NetworkPolicy), Grafana JSON parses, compose has
  services. No Docker/kubectl run.

## 13. README, docs, examples

- Orchestrator updates README with honest status: what v1.0 adds, what was tested
  where, what remains unverified (real Neo4j, Kubernetes cluster, Docker build,
  real cloud LLM providers unless keys exist, real GitHub API). Do not overclaim.
- Agents may add short module docs only in their own files (docstrings). Do not
  edit README/AGENTS/docs/reviews (orchestrator owns).

## 14. Definition of done for each implementer

- Code in your owned files only. Tests added and passing for your area.
- Run targeted tests and report exact commands and counts.
- Report: files changed, commands run, pass/fail counts, known gaps, and anything
  you could not verify in this environment.
- Do not modify existing tests except additive changes in your own test files.
- Keep modules importable with the system `python3` (no import-time psycopg or npm).
