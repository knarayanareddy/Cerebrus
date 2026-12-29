# Round 0 — resolution map

Date: 2026-12-28. Source: `docs/reviews/round-0-security.md`, `round-0-assurance.md`, `round-0-product.md`.
Changes are folded into `docs/ARCHITECTURE_MVP_ADDENDUM.md` unless stated.

## Security

| ID | Finding | Resolution |
|---|---|---|
| S1 | Unsigned approval rows | Addendum §2: `Approval.signature` + `key_id`, `sign_approval`/`verify_approval`/`approval_hash` in `roe.py`; broker verifies signatures and passes only verified approvals; `invalid_approval_count` -> `APPROVAL_INVALID`; `approve` CLI signs one action hash. |
| S2 | Auto-followed redirects | Addendum §4: `http.observe` uses `http.client`, manual redirects (max 3), `check_redirect` per hop, pinned IP, no Host carry-over. |
| S3 | DNS check only first IP | Addendum §2: `EgressGuard.check_url` denies if ANY resolved IP is forbidden/excluded/outside included CIDRs. |
| S4 | Symlink / path escape | Addendum §4: realpath containment in all file tools; `source.list` skips symlinks; unknown params rejected (`MALFORMED_ACTION`). |
| S5 | URL/host canonicalization | Addendum §2: `parse_url`, `canonical_host`, reject userinfo/backslash/non-ASCII/control/numeric non-canonical hosts, un-map IPv4-mapped IPv6, wildcard rules, exclusions win. |
| S6 | Policy precedence + invalid RoE data | Addendum §2: DENY > REQUIRE_APPROVAL > ALLOW; `ROE_INVALID` for negative/NaN caps, bad window, unknown risk, end-exclusive window. |
| S7 | HTTPS with pinned IP | Addendum §4: pinned-IP connect with `server_hostname=host`, `CERT_REQUIRED`, hostname check, no fallback, `TLS_ERROR`. |
| S8 | Untrusted output into viewer/reports | Addendum §5: `html.escape`, CSP/nosniff/no-referrer/no-store, Host allowlist, constant-time token, safe Markdown fences, control-char strip. |
| S9 | Secrets outside raw evidence | Addendum §3/§4: JSON-escaped redaction, Set-Cookie/Authorization redaction, redaction before truncation, redacted snippets/descriptions, tests assert lab key absent from run outputs. |
| S10 | Bundle/manifest authentication | Addendum §3: manifest includes `roe_hash`/`run_id`, optional HMAC signature, `signature_valid` in `verify_bundle`, `evidence verify --key`, wording "integrity relative to manifest". |
| S11 | Symmetric key limitations | Addendum §2 + docs: HMAC format checks, key mode 0600 and permission rejection, ADR-0009 and LICENSE_DECISION name Ed25519 as next step. |
| S12 | Rate-limit key | Addendum §2: canonical host key, 60 s pruning, attempts counted before handler. |
| S13 | `source.list` filtering | Addendum §4: path-component excludes, no symlink follow, depth/size/entry caps. |
| S14 | Kill switch in-process | Addendum §4 + threat model: documented as in-process only; no tool can set it; kill switch beats approval. |
| S15 | Artifact permissions | Addendum §0/§5: 0700 dirs, 0600 files. |
| S16 | No port scope | Charter + threat model + manifest limitations: host scope only. |
| S17–S20 | Approval edge cases, tool drift, URL creds, bundle path safety | Covered by §2, §3, §4 of the addendum and tests. |

## Assurance

| ID | Finding | Resolution |
|---|---|---|
| A1 | VALIDATED not enforced | Addendum §3: `verification_evidence_refs`, `run_id`, different actor/evidence/action ids, proof >= REPRODUCED, set `validated_run_id`. |
| A2 | FIXED trivially satisfiable | Addendum §3: retest run record must exist, be COMPLETED, same engagement/tenant, different run, matching environment digest, fresh evidence. |
| A3 | Proof/severity manipulation | Addendum §3: creation OBSERVED only, no proof downgrade, human-only severity override with reason. |
| A4 | Evidence ownership | Addendum §3: engagement/tenant checks on create/transition/export/list. |
| A5 | Evidence anchoring | Addendum §3: `verify` checks meta copy; `verify_bundle` checks meta, redaction requirement, signature. |
| A6 | Verifier confirms other condition | Addendum §4: verifier matches rule_id + file + sink_fingerprint + occurrence, or HTTP condition/header/cookie exactly. |
| A7 | Static re-derivation is not exploitation | Addendum §4/§5: proof rubric stated; max proof REPRODUCED; report honesty block. |
| A8 | Caller-controlled dedup | Addendum §3: trusted dedup formula, occurrence index, lifecycle rules for CANNOT_CONFIRM/FIXED/FALSE_POSITIVE/ACCEPTED_RISK. |
| B1 | Engagement/tenant binding | Addendum §2: `ENGAGEMENT_MISMATCH`, `TENANT_MISMATCH`. |
| B2 | Audit fail-closed | Addendum §4: `AUDIT_WRITE_FAILED` returns error and skips tool; evidence write failure -> error. |
| B3 | Limits reset on resume | Addendum §4/§5: budget persisted every attempt; supervisor persisted via `persist_hook`; runner reloads. |
| B4 | Approval replay | Addendum §2/§4: `APPROVAL_INVALID`, atomic consume under broker lock, revision mismatch invalidates. |
| B5 | `roe_verified` trusted bool | Addendum §4: broker takes `signing_key` and computes `verify_roe` itself. |
| B6 | Scope edge cases | Addendum §2: canonicalization + tests. |
| B7 | Path containment | Addendum §4. |
| B8 | Secrets in findings/reports | Addendum §4/§5. |
| B9 | Decision detail | Addendum §2: actor, tool version, target, roe revision in detail/event. |
| B10 | RoE immutability | Addendum §2: `revise_roe` guard, end-exclusive window, revision-bound approvals. |
| B11 | Mutable decisions | Addendum §2: decisions append-only. |
| C1 | Incomplete run exits clean | Addendum §0/§5: `EXIT_INCOMPLETE=6`, `EXIT_PAUSED=7`, precedence, incomplete reasons in manifest. |
| C2 | Coverage trivial satisfaction | Addendum §3/§5: runner builds expected; evidence/note requirements; history. |
| C3 | Supervisor semantics | Addendum §4: maxima, whole-run frequency, unseen digest, persisted state, calls from agents/runner. |
| C4 | Objective legality | Addendum §5: explicit transition map. |
| D1 | Resume semantics | Addendum §5: skip DONE, restart others, revision check, cancelled cannot resume, atomic writes. |
| D2 | SARIF/JSON boundaries | Addendum §5: explicit inclusion rules, URI fallback, fingerprints, structural tests. |
| D3 | CLI/scope mismatch | Addendum §5: `approve` CLI defined; `approvals_audit` dropped in favor of events. |
| D4 | Event types / errors | Addendum §0 + models: `EVENT_TYPES`, `FindingError`. |

## Product

| ID | Finding | Resolution |
|---|---|---|
| 1 | Identity conflict | README rewritten; "Cerebrus — AEGIS v0.1 core"; authorized-use notice. |
| 2 | "Find and fix" half-claimed | README status table + manifest limitations: no automated fix; remediation manual. |
| 3 | "Combines four projects" | README says "implements patterns from"; `docs/UPSTREAM_MAPPING.md` per capability. |
| 4 | License/provenance files | Root `LICENSE` (Apache-2.0); `LICENSE_DECISION.md`, `pinned-sources.lock` (honest UNPINNED), `PROVENANCE.md`. |
| 5 | First-run UX | `scope init` CLI + quickstart + `examples/roe.lab.json`. |
| 6 | Approve CLI undefined | `approve` subcommand defined and tested; R2 not in default tool set. |
| 7 | Repo hygiene | `.gitignore` covers out/, DBs, keys, attachments, caches. |
| 8 | CI story | README CI snippet with exit-code semantics; baseline suppression listed as deferred. |
| 9 | Report honesty | Honesty block in report; README states no LLM, no exploit payloads, proof max REPRODUCED. |
| 10 | Viewer contract | Loopback + token + Host check + CSP + escaped HTML; tests. |
| 11 | Gate status | `PRODUCT_CHARTER.md` gate table G0–G5 partial, G6–G11 not started. |
| 12 | Lab key confusion | `LAB_FAKE_API_KEY` named synthetic; tests assert redaction. |
| 13 | Deferred features listed | README deferred table names the deferred brief features. |
