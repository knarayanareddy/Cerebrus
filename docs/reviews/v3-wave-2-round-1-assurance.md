# V3 Wave 2 — Round 1 Correctness & Assurance Review

Date: 2026-12-31. Reviewer: fresh independent correctness/assurance critic. Scope:
local commit `68bf7b7d` over base `9e82b147` on branch
`freebuff/186f5358ba4d2835c4843a04` (items V3-03, V3-04, V3-05, V3-06 per
`docs/ROADMAP_V3.md`). Reviewer did not implement this wave. Also checked whether
the claimed S2-1..S2-8 fixes in `docs/reviews/v3-wave-2-round-1-fixes.md` hold.

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Evidence chain and proof levels | 6/10 | Impact oracles are exercised for real against the loopback lab and clean control; however the trusted layer does not enforce the pinned fixture hash or a loopback origin (AS2-2). |
| Truncation and coverage propagation | 4/10 | Parsers mark their own documents incomplete, but tool-parser coverage is stored under a synthetic run id so the run manifest never carries it (AS2-1). |
| Sessions, persistence and handoff | 8/10 | Real VM sandbox run confirmed cwd/env persistence; footer nonce, spoofing and redaction tests are meaningful; caps are labelled. |
| Crypto and runtime production modes | 7/10 | Production fail-closed paths and VM seccomp tests are real; native crypto paths skipped here; legacy AEAD blobs cannot decrypt in production (AS2-5). |
| Proxy, tunnel framing and receipts | 7/10 | Inner-request re-checks, framing rejection and blocked receipts are tested; CONNECT writes a success receipt before the TLS handshake (AS2-3). |
| Tooling, taint and autofix gates | 6/10 | Parser fixtures/redaction/dedup and regression-gate tests are sound; no real binaries run; nmap count undercounts (AS2-4). |
| Tests and fake-vs-live honesty | 7/10 | 226 focused tests pass; benchmark goldens were raised, not lowered; caps are explicit; the trusted-layer pin gap has no negative test. |
| Fix record vs code | 6/10 | S2-3, S2-4, S2-5, S2-6, S2-8 fixes match the code; S2-1/S2-2 claims overstate trusted-layer verification (AS2-2). |

## 2. Findings

### AS2-1 — High — Tool-parser coverage/truncation is stored under a synthetic run id, so the affected run stays clean

- **Where:** `aegis/tool_manifests.py:243-257` (line 251:
  `run_id=str(getattr(context, "run_id", "") or f"tool:{name}")`),
  `aegis/tools.py:56-63` (`ToolContext` has no `run_id` field),
  `aegis/broker.py:351-359` (context built without `run_id`),
  `aegis/runner.py:604-608` and `aegis/runner.py:1537-1538` (runner reads
  accounting with `run_id=chosen_run_id`).
- **Evidence:** `ToolContext` never has `run_id`, so every manifest tool
  execution falls back to `run_id="tool:<name>"`. Reproduced with a mocked
  truncated Nuclei run (`truncated=True`, stdout `{broken\n`) using the same
  context construction as `tests/test_tool_manifests.py`:
  `tool run_id attr: <missing>`; `all docs run_ids: ['tool:nuclei.scan']`;
  `scan_accounting(store, "eng_tools", run_id="run_actual")` returned `[]`.
  The existing test only asserts that some parser engine exists in any
  accounting document (`tests/test_tool_manifests.py:171-175`), not that the
  run's own manifest or `coverage_accounting`/`truncation_reasons` includes it.
- **Why it matters:** The V3-05 acceptance check is "parser failure/truncation
  makes affected coverage incomplete". In a run, a truncated or malformed
  Nuclei/sqlmap/Semgrep/nmap output records incomplete coverage under a key the
  runner never reads, so the manifest, report and exit code can show clean,
  complete coverage. Manifest tools are opt-in today (not in the default
  registry), which limits exposure, but the integration contract is fail-open
  for the run that invoked them.
- **Required fix:** Carry the real run id into `ToolContext` (add an optional
  `run_id: str = ""` field and set it where the runner/broker creates the
  context for a run, or record coverage against the active run through an
  explicit context field). Keep `tool:<name>` only as a clearly labelled
  non-run fallback. Add a test that executes a manifest tool inside a run
  context, then asserts `scan_accounting(store, engagement_id, run_id=run_id)`
  contains `parser:<tool>` and that `truncation_reasons` / manifest
  `incomplete_reasons` include the parser reason.
- **Acceptance check:** A truncated, timed-out or malformed tool output
  produced during a run makes that run's manifest `coverage_accounting`,
  `truncation_reasons`, `incomplete_reasons` and exit code incomplete; the
  clean-output case stays complete.

### AS2-2 — Medium — Trusted verification does not enforce the pinned fixture hash, loopback origin or URL/object binding for impact harnesses

- **Where:** `aegis/proof_harnesses.py:631-729` (`verify_harness_payload`),
  `aegis/proof_harnesses.py:446-510` (`validate_oracle_evidence`),
  `aegis/proof_harnesses.py:405-444` (`_observable_digest`), and
  `aegis/proof_harnesses.py:1093-1100` (pin check exists only in
  `_proof_harness_tool`). Caller: `aegis/findings.py:832-854`
  (`record_proof` trusts `verify_harness_payload` for `proof.harness`).
- **Evidence:** (a) `PINNED_LAB_SHA256` is checked only when the tool runs;
  `verify_harness_payload` never reads `payload["source_sha256"]`, and that
  field is not in `_observable_digest`. (b) `ORIGIN_RE`
  (`aegis/proof_harnesses.py:82`) accepts any `http(s)://host[:port]`;
  `validate_oracle_evidence` checks only that pattern, not loopback.
  (c) `verify_harness_payload` does not check that `url`/`control_url` (or
  `callback_url`/`events_url`) share the oracle `origin`, or that the URL path
  is `/lab/objects/<object_id>`. (d) Command run on HEAD: a valid IDOR payload
  built with `build_harness_contract` verified as `(True, '')`; changing
  `source_sha256` to `""`, to 64 zeroes, or deleting it also returned
  `(True, '')`. (e) The trusted-layer test itself
  `tests/test_proof_classes.py:759-790` (`ProofClassRecordProofTests`) builds
  its "verified pair" base without `source_sha256`, and `record_proof` accepts
  it as `IMPACT_DEMONSTRATED`. The S2-1/S2-2 fix record says the pin and
  one-origin binding are required and validated, but that holds only at tool
  execution, not in the trust boundary.
- **Why it matters:** `record_proof` is the layer that must not trust
  action-layer claims. A payload whose oracle fields have the right shape but
  whose fixture hash is missing or wrong, or whose origin is a non-loopback
  host, still upgrades a finding to `IMPACT_DEMONSTRATED`. This fails the
  S2-1/S2-2 acceptance checks at the trusted layer and weakens the provenance
  of the two new impact oracles.
- **Required fix:** In `verify_harness_payload`: require
  `payload["source_sha256"] == PINNED_LAB_SHA256` for `IMPACT_HARNESSES`
  (include it in `build_harness_contract`/`_observable_digest` so the hash is
  bound); restrict oracle `origin` to loopback hosts
  (`127.0.0.1`, `[::1]`, `localhost`); require `url`/`control_url` for
  `idor_two_account` to share that origin and use `/lab/objects/` paths with
  the declared `object_id`; require `url`, `callback_url`, `events_url` for
  `ssrf_callback` to share the origin and lab paths. Add negative tests:
  omitted/wrong `source_sha256`, non-loopback `origin`, mismatched URL
  origin/port and path/object mismatch must fail `verify_harness_payload` and
  `record_proof`; keep the positive two-action lab pair (with the pinned hash)
  passing.
- **Acceptance check:** Crafted payloads with a missing/wrong fixture hash, a
  non-loopback origin, or a URL that does not address the declared object or
  origin fail verification before `record_proof`; the valid two-action lab pair
  still verifies.

### AS2-3 — Low — CONNECT success receipt is written before the TLS handshake; a failed handshake leaves a success-looking receipt

- **Where:** `aegis/proxy.py:670-677` (`prepare_connect` writes a receipt with
  `blocked=False, status=200, tunnel_mitm=True`), `aegis/proxy.py:874-887`
  (`do_CONNECT` writes 200, wraps the socket and swallows handshake
  exceptions).
- **Evidence:** Code path review: the 200 receipt is persisted before
  `ctx.wrap_socket(...)`; any `ssl`/timeout exception in `do_CONNECT` is caught
  by `except Exception: pass`, with no blocked or failed receipt written.
- **Why it matters:** The receipt ledger can show an established MITM tunnel
  for a connection where the TLS handshake failed or never started. It is a
  minor evidence-accuracy gap, not an authorization bypass (every inner request
  is re-checked).
- **Required fix:** After the handshake attempt, write an outcome/update receipt
  (for example `tunnel_status: "handshake_failed"` / blocked receipt with the
  exception class), or mark the pre-handshake receipt as
  `negotiated_pending_handshake` and emit a terminal event. Add a loopback test
  with a client that rejects the certificate (when `cryptography` is present)
  or a socket that closes immediately.
- **Acceptance check:** A failed handshake produces a receipt that marks the
  tunnel as failed/blocked; a successful handshake and inner request still
  produce the expected receipts.

### AS2-4 — Low — nmap parser `record_count` undercounts hosts when an explicit `asset` is supplied

- **Where:** `aegis/tool_parsers.py:488-490` (`record_count=len(assets) +
  dropped`), with `target_asset = _redact(asset or address, 300)`
  (`aegis/tool_parsers.py:452`).
- **Evidence:** When `asset` is passed, every host maps to the same `asset`
  value; `assets` has one entry, so `record_count` is `1 + dropped` regardless
  of the number of `<host>` elements parsed. With no `asset`, each distinct
  host address becomes one asset entry.
- **Why it matters:** Coverage counts are advisory but feed manifests and
  reports; a multi-host nmap scan with an explicit asset reports a record count
  that does not match the parsed host/port records.
- **Required fix:** Count hosts (or host/port pairs) explicitly in the loop and
  use that count for `record_count`; add a fixture with two hosts and an
  explicit `asset`.
- **Acceptance check:** A two-host fixture with an explicit `asset` reports
  `record_count == 2` (and the expected facts/assets), with `complete` true.

### AS2-5 — Low — Production crypto mode cannot decrypt pre-existing `AEGIS1` blobs and has no documented migration path

- **Where:** `aegis/crypto.py:713-720` (`aead_decrypt` raises
  `PURE_BACKEND_FORBIDDEN` when `require_native_crypto()` and the label is not
  `AEAD_LABEL_V2_NATIVE`).
- **Evidence:** Code path review: in production mode, legacy `AEGIS1` and
  `aegis-aead-v2-pure` blobs are refused, not just new encryption. No migration
  helper or operator note was found in the Wave 2 diff.
- **Why it matters:** Fail-closed is correct for new writes, but flipping
  `AEGIS_REQUIRE_NATIVE_CRYPTO=1` on an existing deployment can make stored
  evidence undecryptable unless it was written with the v2 native label. The
  deployment cap should be explicit so operators do not discover this during a
  restore.
- **Required fix:** Document the compatibility boundary in the V3 addendum or
  Runbook (what labels decrypt in production mode and the re-encryption
  requirement), and add a test that asserts production mode refuses non-native
  labels with a clear error. A migration/decrypt-only flag can be deferred as a
  cap, but must be written down.
- **Acceptance check:** Docs state that only `aegis-aead-v2-native` blobs
  decrypt in production mode and how to migrate; the refusal test exists.

## 3. What was NOT verified

- Full Python test suite on this tree (parent run not observed by this
  reviewer). Focused suites were run:
  `python3 -m unittest tests.test_proof_classes tests.test_proof_harness
  tests.test_proof_semantics tests.test_proof_plugins tests.test_tool_parsers
  tests.test_tool_manifests tests.test_static_analysis tests.test_proxy
  tests.test_sessions tests.test_browser tests.test_v3_runtime_hardening
  tests.test_crypto tests.test_sandbox tests.test_benchmark_schema` →
  `Ran 226 tests`, `OK (skipped=2)` (native-crypto production test and positive
  TLS MITM test skipped because `cryptography` is not installed here).
- Native `cryptography` paths: production signing/AEAD with the native backend,
  positive CONNECT MITM handshake, certificate generation. Skipped locally.
- Docker/Compose/Kind image builds, worker/proxy containers in production mode,
  Kubernetes seccomp enforcement, rootless Podman/gVisor, AppArmor/SELinux. In
  particular, whether the restricted worker pod
  (`deploy/k8s/05-worker.yaml`: non-root uid 10001, all capabilities dropped,
  `allowPrivilegeEscalation: false`, `RuntimeDefault` seccomp) can run the
  required `unshare` + seccomp production sandbox was not verified here; the
  production sandbox mode fails closed if it cannot, so this is a deployment
  risk, not tested here.
- Real Nuclei, sqlmap, Semgrep and nmap binaries or tool images; all parser
  tests use golden/fake outputs. The Semgrep rule pack under
  `deploy/docker/tools/semgrep-rules/` is not executed.
- Browser driver container, Playwright session execution, console live view.
- PostgreSQL/CI jobs for the Wave 2 tree.

## 4. Verdict

CHANGES REQUIRED
