# Round 1 — Security Architecture code review (AEGIS v0.1)

Reviewer: Security Architecture Reviewer (original expert panel), round 1 (adversarial code review)
Date: 2026-12-28
Scope: `aegis/*.py` (roe, scope, egress, policy, store, redaction, evidence, findings, coverage, supervisor, gateway, tools, broker, agents, report, runner, viewer, cli), `docs/ARCHITECTURE_MVP.md`, `docs/ARCHITECTURE_MVP_ADDENDUM.md`, `docs/reviews/round-0-resolution.md`.
Methods: full audit of the trust-boundary code, `python3 -m unittest discover -s tests -t .` (333 tests, OK, 285 s), targeted adversarial probes (scope/URL table, forbidden IPs, viewer HTTP probes), and a real end-to-end CLI quickstart run against `labs/vulnerable_app/app.py` on loopback. No product code changed.

## 1. Rating and verdict

**Security readiness of v0.1: 8 / 10.**

**Verdict: FIX REQUIRED — no blocker, one high (resume environment provenance), three low findings.** The admission gate, egress pinning, signed approvals, path containment, redaction, evidence integrity, viewer hardening, and fail-closed exit semantics that were required in round 0 are implemented and hold up under probing. The remaining high finding is an integrity/provenance gap on run resume; it does not allow scope escape, approval forgery, or a false `VALIDATED`. It is small to fix and must be fixed before v0.1 is called done.

## 2. Findings

### R1S-1 — HIGH — Resume trusts the stored environment and keeps its digest even after inputs/content changed

- Where: `aegis/runner.py:597-603` (fresh `environment` and `environment_digest` are computed), `aegis/runner.py:615-634` (`if resuming:` overwrites `environment_digest` and `environment` from the stored run record with no comparison).
- Code:
  ```python
  if resuming:
      ...
      environment_digest = str(existing_run.get("environment_digest") or environment_digest)
      if isinstance(existing_run.get("environment"), dict):
          environment = dict(existing_run["environment"])
  ```
- Evidence (reproduced): pause a run, edit `app.py` in the mounted source root, resume with the same `run_id`:
  ```
  first: PAUSED 7
  resume: COMPLETED 0
  actual new source digest: sha256:d4a5eca6ebc3e2310fb9969719545f0427e3c227f7513514b4b62506353d9d28
  run record stored source digest: sha256:1dd83f519f1b48cff38ace2c1a90ec47700c9ee52b76c0ddffde1d1a620b6b2d
  STALE? True | old==new: False
  ```
- Impact: a resumed run scans the new content (or a different `--source-root` / `--url`) but records the old environment digest. Findings created after the resume inherit that stale `discovery_environment_digest` (`agents.py` passes `ctx.environment_digest`), and the run record stored for `FIXED` checks (`findings._check_fixed`) carries it. The environment-digest equality required for `FIXED` then no longer means "same source/target", which weakens round-0 item A2. It also makes the run manifest's provenance inaccurate for the scanned content.
- Required fix: in the resuming branch compare the freshly computed `environment` with `existing_run.get("environment")`; if they differ, return `_denied("ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED")` (exit 3, zero new actions) or require a new `run_id`. Only reuse the stored digest when the fresh `environment` is equal.
- Required tests: (a) pause → modify source → resume → exit 3, no new actions, stored run record unchanged; (b) pause → resume with unchanged inputs → completes with the same digest; (c) pause → resume with different `--url` → exit 3.

### R1S-2 — LOW — Dead `RUN_WAS_DENIED_USE_NEW_RUN_ID` guard; reusing the run id of a DENIED run starts a fresh run

- Where: `aegis/runner.py:510-521` (`_denied` record has no `roe_hash`/`roe_revision`), `aegis/runner.py:615` (`resuming` requires `roe_hash is not None`), `aegis/runner.py:630-631` (guard is unreachable for denied records).
- Impact: after a policy-denied run, calling `run_scan` again with the same `run_id` and a now-valid RoE silently overwrites the DENIED record with a new RUNNING run instead of refusing. No policy bypass (the new RoE is re-validated), but the documented contract ("`RUN_WAS_DENIED_USE_NEW_RUN_ID`") is not enforced and the denial audit record is replaced.
- Required fix: compute `resuming` from record presence (`isinstance(existing_run, dict) and existing_run.get("status")`) and make the DENIED check independent of `roe_hash`; or include `roe_hash`/`roe_revision` in the `_denied` record.
- Required test: denied run → fix RoE → same `run_id` → exit 3 `RUN_WAS_DENIED_USE_NEW_RUN_ID`, no actions executed.

### R1S-3 — LOW — `create_approval` signs an approval for an action from another engagement/tenant

- Where: `aegis/broker.py:123-170`; the only gate is `if not self.roe_verified or not self._signing_key` (line 133). `Approval(... engagement_id=action.engagement_id ...)` (line 147-149) is built from the action without requiring `action.engagement_id == self.roe.engagement_id` and `action.tenant_id == self.roe.tenant_id`.
- Impact: the `approve` CLI (`aegis/cli.py::_cmd_approve_action`) will sign and store an approval row for any action found in the store, including one from a foreign engagement. It is not exploitable: `evaluate_action` denies the foreign action itself with `ENGAGEMENT_MISMATCH`/`TENANT_MISMATCH`, and an approval only matches an action with the same engagement id and hash. It is still an approval capability that should be scoped to the verified RoE.
- Required fix: in `create_approval`, raise `ValueError("ENGAGEMENT_MISMATCH")` / `ValueError("TENANT_MISMATCH")` unless the action matches the broker's RoE. Add a broker test.

### R1S-4 — LOW — `run_scan` raises `AttributeError` instead of returning exit 5 when `roe` is not a `RoE`

- Where: `aegis/runner.py:564-565` calls `_denied("ROE_NOT_APPROVED")`, and `_denied` (lines 509-533) immediately reads `roe.engagement_id` and calls `roe_hash(roe)`. If a caller passes a non-`RoE` object with `signing_key=None`, this raises before the function's `try` block.
- Impact: programmatic misuse only; the CLI always constructs `RoE` via `RoE.from_dict` and invalid JSON exits 5 before `run_scan`. Contract says invalid input exits 5.
- Required fix: check `isinstance(roe, RoE)` before `_denied`, or make `_denied` tolerate a non-`RoE` object and return `EXIT_INVALID`/`EXIT_POLICY` cleanly. Add a unit test.

## 3. Optional notes (not required for acceptance)

- Approval consumption is atomic only within one process (`threading.RLock` in `ActionBroker.execute`, `aegis/broker.py:216`). Two broker processes sharing one SQLite store could both read an unconsumed approval and both execute. v0.1 is a single-process CLI and docs say the store is a trusted local boundary; if parallel workers are added, use a conditional SQL update (`UPDATE ... WHERE consumed_at IS NULL`) as the consume primitive.
- `ActionBroker` computes `roe_verified` once at construction and keeps a reference to the mutable `RoE` dataclass (`aegis/broker.py:84`, `self.roe`). In-process agents could mutate it. This is outside the v0.1 trust model (deterministic in-process agents, no LLM loop); a frozen copy or per-evaluation verification would tighten it for v0.2.
- SARIF results set `properties.verified = True` unconditionally for confirmed findings; it is only reached for `CONFIRMED_STATUSES`, so it is currently accurate, but a later status change (for example a manual revert) could make this property stale. Deriving it from `status in CONFIRMED_STATUSES` is cheaper than trusting the filter.

## 4. Round 0 findings verified fixed

Checked in code, by the passing test suite (333 tests), and by the probes/run below:

| Round-0 item | Status | How verified |
|---|---|---|
| S1 unsigned approvals | fixed | `roe.py` approval sign/verify; broker verifies signatures and passes only verified approvals (`broker.py:236-252`); policy emits `APPROVAL_INVALID`; `test_broker.py` / `test_roe.py` pass |
| S2 redirects auto-followed | fixed | `tools.py::_http_observe` uses `http.client`, manual hop loop (max 3), `egress.check_redirect` per hop, pinned IP; tests pass |
| S3 first-IP DNS check | fixed | `egress.py` iterates all resolved IPs and denies on any forbidden/excluded/out-of-CIDR answer; probe of metadata/mapped/link-local IPs returned forbidden as expected |
| S4 symlink/path escape | fixed | `tools.py::_resolve_in_root` realpath + `is_relative_to`; `source.list` skips symlinks; `_check_params` rejects unknown keys |
| S5 URL/host canonicalization | fixed | 25-case probe: numeric hosts (`2130706433`, `0x7f.1`, `127.1`, `0177.0.0.1`), userinfo, backslash, mapped IPv6, trailing dot, wildcard/apex, CIDR exclusion all behaved as required |
| S6 precedence + RoE validation | fixed | `policy.py` evaluates all codes with DENY > REQUIRE_APPROVAL > ALLOW, `ROE_INVALID`, end-exclusive window, `KILL_SWITCH_ACTIVE` first |
| S7 HTTPS pinned IP | fixed | `tools.py::_single_request` wraps socket to pinned IP with `server_hostname=parsed.host`, `CERT_REQUIRED`, `check_hostname=True`, `TLS_ERROR` with no fallback |
| S8 viewer/report untrusted output | fixed | Live viewer probe: no token 403, wrong token 403, bad `Host` 403, good token 200; no raw `<script>` or tag injection in body; CSP `default-src 'none'; style-src 'unsafe-inline'` and `nosniff` present; `report.py` escapes inline Markdown, strips control chars, uses safe fences |
| S9 secrets outside raw evidence | fixed | Real CLI run on the lab: `grep -rl "sk-lab-not-a-real-key-0123456789"` found the key in **no** file under `out/` (redacted evidence, bundle, `report.md`, `findings.json`, `findings.sarif`, manifest), including raw blobs (tool outputs are redacted before storage) |
| S10 bundle authentication | fixed | Real bundle: `evidence verify --bundle out/evidence-bundle --key operator.key` → `{"valid": true, "errors": [], "checked": 23, "signature_valid": true}`; manifest carries `roe_hash`, `run_id`, `note` |
| S11 symmetric key handling | fixed | `load_key` rejects group/other permissions and keys < 32 bytes; strict `hmac-sha256:<64hex>` format; docs state the HMAC limitation |
| S12 rate-limit key | fixed | `policy.py` keys on canonical `parsed_target_url.host`; `broker.py` records via `extract_host` (same canonical host); timestamps pruned at 60 s before counting |
| S13 source.list filtering | fixed | Directory names filtered by component in `os.walk(followlinks=False)`; files > 1 MB skipped; entry and depth caps |
| S14 kill switch | fixed | `policy.py` checks kill switch before RoE/approvals; no tool sets it; documented as in-process |
| S15 permissions | fixed | Probe `stat`: `out` 700, `out/evidence-store` 700, `report.md` 600, `run-manifest.json` 600, `operator.key` 600 |
| S16 host vs port scope | fixed (documented) | Charter, threat model, and manifest limitations say host scope only |
| S17–S20 | fixed | Consumed/expired/revision-mismatch approvals → `APPROVAL_INVALID` + ask; GET/HEAD only, 64 KB body cap, 100 headers; URL credentials and JSON-escaped secrets redacted; bundle `files` paths reject `..`/absolute/backslash |
| A1–A8 | fixed | `findings.py` enforces independent actor, new evidence refs, distinct action ids, run id, proof >= REPRODUCED, human-only severity override with reason, OBSERVED-only creation, trusted dedup key with occurrence, re-discovery lifecycle rules; retest run record + environment digest for `FIXED` |
| B1–B7, B9–B11, C1–C4, D1–D4 | fixed | Present in code and covered by the passing suite (engagement/tenant binding, audit-before-execute fail-closed, persisted budget/supervisor, scope edge cases, append-only decisions/events, exit precedence with `EXIT_INCOMPLETE=6`/`EXIT_PAUSED=7`, coverage evidence/note rules, objective transition map, SARIF/JSON boundaries, CLI `approve`/`scope init`) |

Product round-0 checks that touch security also hold: README identity and authorized-use notice, "no automated fix", "no LLM required", no forbidden marketing phrases in README/docs, `.gitignore` covers `out/`, `*.db`, keys, and attachments.

## 5. Probe summaries (for reproduction)

1. Full suite: `python3 -m unittest discover -s tests -t .` → `Ran 333 tests in 285.412s — OK`.
2. End-to-end quickstart on loopback (`scope init` → `scope approve` → `run` against `labs/vulnerable_app/app.py` on `127.0.0.1:18765`): exit `2`, `COMPLETED`, 13 findings all `VALIDATED` / `REPRODUCED`, expected coverage `{repo:local/vulnlab: [source_review], 127.0.0.1: [passive_http]}` fully accounted, bundle verified with key, lab key absent from all outputs, run duration ~21 s.
3. Scope/URL table: 25 cases, all matched the required allow/deny result.
4. Viewer probes: 403 without token, 403 with wrong token, 403 with wrong `Host`, 200 with token; injected `<script>`/`onerror` payloads served escaped only.

## 6. Bottom line

Fix R1S-1 (resume environment comparison) before release; R1S-2, R1S-3, and R1S-4 are small hardening fixes in the same pass. After those four changes and their tests, I expect this review to reach `NO FURTHER REQUIRED CHANGES` for v0.1 security.
