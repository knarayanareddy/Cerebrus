# Cerebrus — AEGIS v2 Wave 4 — Product & Provenance Critic — Round 1

Date: 2026-12-30
Scope: V2-11, V2-12, V2-13, V2-14, V2-15 (Wave 4 working tree on branch
`freebuff/multi-agent-ai-penetration-testing-tool`; implementation is staged, docs
updates are partly unstaged). Reviewer: fresh Product & Provenance Critic (did not
implement or fix this wave).

## Commands run

- Inspected the full staged Wave 4 diff and shared-doc changes:
  `git status --short`, `git diff --cached --stat`, `git diff --cached <files>`.
- Read `docs/ARCHITECTURE_V4.md`, `AGENTS.md`, `docs/EXPERTS_V2.md`,
  `docs/review-process.md`, `docs/ROADMAP_V2.md`, `README.md`,
  `docs/UPSTREAM_MAPPING.md`, `docs/EVALUATION.md`, `docs/OPERATIONS.md`,
  `docs/SUPPLY_CHAIN.md`, `docs/BENCHMARKS.md`, `docs/DRILLS.md`,
  `docs/RELEASE.md`, `docs/THREAT_MODEL.md`, `docs/PRODUCT_CHARTER.md`,
  `releases/benchmarks/**`, `deploy/**`, `.github/workflows/**`, `fuzz/**`,
  `security/**`, `tests/fixtures_compat/**`.
- YAML parse: `ruby -ryaml -e '... YAML.load_file ...'` on
  `.github/workflows/{ci,security,release,live-adapters}.yml` and
  `schemas/openapi.yaml` → all `ok`.
- Frozen result checksum:
  `shasum -a 256 releases/benchmarks/v2.0.0-rc.0/local-lab-smoke-0693437.json` →
  `5242739d3aec7b9c6e6a11ad888cb9d85c93ea699cf9d6e52ad84c9e0ffc553c`, matches the
  `.sha256` sidecar; `benchmarks/publish_result.py --check ...` → `valid: true`.
- Targeted tests:
  `/opt/homebrew/bin/python3.13 -m unittest tests.test_release_artifacts
  tests.test_benchmark_publish tests.test_benchmark_schema tests.test_compat_upgrade
  tests.test_fuzz tests.test_retention_job` → `Ran 103 tests`, `FAILED (failures=1)`:
  `test_clean_repo_has_no_findings` flags `docs/reviews/v2-wave-4-round-1-security.md:96`
  (`private-key`). The other 102 tests pass.
- Secret scan: `/opt/homebrew/bin/python3.13 scripts/scan_secrets.py` → exit 1,
  same review-file finding.
- Coverage: `cd controlplane && go test -count=1 -coverprofile=/tmp/aegis-cover-product.out ./...`
  then `python3 ../scripts/check_go_coverage.py --profile ...` → `ok: true`;
  measured `internal/api` 75.19% (threshold 70), `internal/auth` 89.55% (threshold 80).
- Release-derived probe: `docs/RELEASE.md` section 6 still lists V2-13 features as
  future roadmap items (see PROD4-5).

## 1. Ratings

| Area | Rating | One-line reason |
|---|---|---|
| Claim vs implementation and honesty labels | 8/10 | Core wording stays non-production/non-parity; caps for reference baselines, XBOW, live services, CI and drills are explicit. Several primary status lines still contradict Wave 4 delivery (PROD4-1, PROD4-5). |
| Roadmap/experts/README/threat-model consistency | 7/10 | Wave 4 status and caps are recorded in ROADMAP/EXPERTS/THREAT_MODEL; README primary scanner and benchmark status lines and charter baseline tables are stale or need clearer supersession markers. |
| Frozen result links, checksum, and provenance | 7/10 | Checksum and `--check` pass and `unsupported` stays visible; published file is named for base commit `0693437` while generated from a dirty Wave 4 tree with changed scanner rules, so provenance/reproducibility is ambiguous. |
| Provenance of fixtures, synthetic keys, and new tools | 8/10 | `tests/fixtures_compat/README.md` states the synthetic HMAC key is test-only; corpora/fuzz docs are explicit; no new runtime dependency was added. Secret scan collision on review text is a real CI artifact issue (PROD4-4). |
| Developer onboarding and documented commands | 7/10 | New docs (`OPERATIONS`, `SUPPLY_CHAIN`, `BENCHMARKS`, `DRILLS`) have commands, and README links them; README's main Tests section still omits the new Wave 4 checks and states "Linux" while recorded runs are Darwin arm64. |
| CI/workflow docs and supply-chain policy consistency | 6/10 | Workflows YAML-parse and pin actions/tools, but the exception registry is only consumed by the secret scanner; dependency/image scans use separate mechanisms and the registry policy severity conflicts with `pip-audit`'s "any vulnerability" behavior. |
| Deploy/TLS/operations docs and caps | 8/10 | `docs/OPERATIONS.md`, `deploy/tls/`, metrics token wiring and OIDC/SAML/single-replica caps are clear and labeled unverified; minor stale text in README deployment line. |
| Benchmark/chaos numbers traceability | 8/10 | `docs/BENCHMARKS.md` and `docs/DRILLS.md` record date, interpreter/platform, command, commit/dirty status and local-only limits; coverage baseline numbers in docs are stale vs the latest measured run. |
| Migration numbering and release notes | 8/10 | `migrations/0004_identity.sql`, README layout, deploy README and operations guide agree; `docs/RELEASE.md` section 6 limitations were not updated for delivered V2-13 items. |
| License/notices for new dependencies | 9/10 | No new Python/Go runtime dependencies; new tooling is stdlib/CI-only. |

## 2. Findings

### PROD4-1 — Medium — Evaluation docs and README contradict the published local result and AST scanner

- **Where:** `README.md:11`, `README.md:47`, `docs/EVALUATION.md:3-5`,
  `docs/EVALUATION.md:25-27`, `docs/EVALUATION.md` section 3 table.
- **Evidence:** `README.md:47` says "No public benchmark results, comparative runs,
  or XBOW scores exist yet" while `docs/EVALUATION.md` section 12 and
  `releases/benchmarks/README.md` announce a published, checksummed frozen local
  result. `docs/EVALUATION.md:4` still says "**No public benchmark result exists
  yet.**" `README.md:11` and `docs/EVALUATION.md:25` describe `code.scan` as
  "nine line regexes"/"nine source regex rules", but Wave 4 wires four
  `AEGIS-AST-*` rules into the default `scan_text` (`aegis/static_analysis.py`,
  `aegis/tools.py` `RULESET_VERSION` 1.1). The fixture-class table still labels
  authenticated labs/container targets as planned V2-10/V2-11 without noting
  Wave 3/4 caps (proof harnesses delivered, browser driver manifest unbuilt).
- **Why it matters:** A reader can either miss the published local smoke result or
  believe the default scanner is unchanged from v1.0. Acceptance for V2-12 requires
  claims to cite versioned results, and V2-11 requires honest scanner description.
- **Required fix:** Update the top status lines and primary scanner descriptions:
  say "no comparative/public effectiveness result or XBOW score exists; one frozen
  deterministic local smoke result is published at `<path>`" and describe the
  default rule set as nine regex rules plus four `AEGIS-AST-*` rules (keeping lab
  counts unchanged). Update the fixture-class statuses to Wave 3/4 delivered/capped
  state.
- **Acceptance check:** `grep -rn "No public benchmark result exists yet\|No public
  benchmark results" README.md docs/EVALUATION.md` returns none (or only negated
  comparative wording); scanner description references AST rules; docs link the
  frozen result path and checksum.

### PROD4-2 — Medium — Exception registry is not wired to dependency/image scans and severity policy disagrees

- **Where:** `.github/workflows/security.yml:44-52`, `.github/workflows/security.yml:75-87`,
  `.github/workflows/ci.yml` image-scan step, `security/exception_registry.json:3-8`,
  `security/trivyignore.txt:1-4`, `docs/SUPPLY_CHAIN.md:29-49`,
  `scripts/scan_secrets.py:128-158`.
- **Evidence:** `security/exception_registry.json` says it "records every allowed
  exception" with owner/expiry and policy `fail_on_dependency_severity:
  ["high","critical"]`. Only `scripts/scan_secrets.py` reads it (`--exceptions`
  default). `pip-audit -r security/audit-requirements.txt` and `govulncheck ./...`
  have no exception-registry path; Trivy uses a separate free-form
  `security/trivyignore.txt` with no expiry/owner parser. `docs/SUPPLY_CHAIN.md:41`
  says Python dependencies fail on "any known vulnerability (stricter than
  high/critical policy)", contradicting the registry's declared high/critical
  dependency policy. Acceptance for V2-14 asks for dependency, secret and image
  scans to fail on defined severity with an exception registry.
- **Why it matters:** Exception governance is inconsistent across controls. An
  exception recorded in the registry would not suppress/pass an image or
  dependency finding, and an expired Trivy ignore entry is not enforced by code.
- **Required fix:** Either extend the registry workflow to dependency/image scan
  results (for example a stdlib filter/checker that validates registry entries and
  expiry and translates approved exceptions for pip-audit/govulncheck/Trivy) or
  explicitly scope the registry to secret scan in docs and add a schema/expiry
  check for Trivy ignores too; align `fail_on_dependency_severity` with the actual
  CI behavior. Do not weaken fail-closed expiry.
- **Acceptance check:** Docs and workflow agree on which mechanism governs each
  control and severity; tests or scripts demonstrate expired/malformed exceptions
  fail closed (or the documented cap is explicit and no registry claim of "every
  allowed exception" remains).

### PROD4-3 — Medium — Frozen result filename claims base commit `0693437` but was generated from a dirty Wave 4 tree

- **Where:** `releases/benchmarks/v2.0.0-rc.0/local-lab-smoke-0693437.json`,
  `releases/benchmarks/README.md:8-14`, `docs/EVALUATION.md` section 12.
- **Evidence:** Filename/sidecar and docs name commit `0693437`, but the docs say
  it was "generated from the Wave 4 working tree on top of base commit `0693437`".
  The result JSON's `runner`/`environment` fields contain no commit or dirty-tree
  marker, and Wave 4 changes the default scanner (`RULESET_VERSION` 1.1, AST rules),
  so a clean checkout of `0693437` cannot reproduce the same result. The publication
  convention in `releases/benchmarks/README.md` is `<suite>-<commit>.json` for a
  frozen run.
- **Why it matters:** Provenance of a frozen result is ambiguous: readers cannot
  tell from the JSON alone which code tree produced it, and the named commit is
  not the tested tree. That undermines the "independent runner reproduces from a
  clean checkout" contract.
- **Required fix:** After the final Wave 4 commit, run the benchmark on the clean
  commit and publish a new immutable result (do not overwrite the existing one)
  named for the final commit; or add explicit `source_commit`/`dirty`/`base_commit`
  provenance to the published JSON/metadata and rename/label it clearly as a dirty
  working-tree run. Update `releases/benchmarks/README.md`, `docs/EVALUATION.md`
  and `docs/UPSTREAM_MAPPING.md` links/checksums.
- **Acceptance check:** Published JSON/metadata identifies the exact tested tree;
  documented reproduction command on that clean tree yields the documented
  outcomes; checksum and `publish_result.py --check` pass.

### PROD4-4 — Medium — Review artifact causes secret scan and `tests.test_fuzz` failure

- **Where:** `docs/reviews/v2-wave-4-round-1-security.md:96`,
  `scripts/scan_secrets.py`, `tests/test_fuzz.py:118-121`, `README.md:31`.
- **Evidence (reproduced):** `/opt/homebrew/bin/python3.13 scripts/scan_secrets.py`
  exits 1 with one finding `{"rule":"private-key","path":
  "docs/reviews/v2-wave-4-round-1-security.md","line":96,...}`;
  `/opt/homebrew/bin/python3.13 -m unittest tests.test_fuzz tests.test_release_artifacts`
  fails `test_clean_repo_has_no_findings` on the same file. The review record quotes
  a key-header literal as evidence. `README.md:31` currently claims "secret scan
  ... pass locally".
- **Why it matters:** Once the Wave 4 review records are committed, the full Python
  suite and the new CI `secret-scan` job fail on repository content. The scanner
  itself is doing its job; the committed artifact is the problem.
- **Required fix:** Sanitize the review record's evidence wording (describe the
  header pattern without the literal token; keep the finding and reproduction
  command intact), or add a narrowly scoped registry exception only if policy
  permits and it is justified; do not disable the scanner or exclude whole
  `docs/reviews` trees. Verify after all review records are staged/committed.
- **Acceptance check:** `python3 scripts/scan_secrets.py` exits 0 and full
  `python3 -m unittest discover -s tests -t .` passes with all review files present.

### PROD4-5 — Medium — Release limitations still describe V2-13 items as future roadmap items

- **Where:** `docs/RELEASE.md:300-302`; related `README.md:253`.
- **Evidence:** `docs/RELEASE.md` section 6 says "Multi-tenant hosting, external
  IdP/MFA, SSE stream tickets, evidence key rotation jobs and retention jobs are
  later roadmap items (V2-13) unless stated otherwise in the release notes." Wave 4
  delivers local TOTP MFA, SSE single-use tickets, retention and key-rotation
  scripts; only OIDC/SAML federation, multi-replica shared state and live drills
  are caps. `README.md:253` says "TLS is not configured; terminate it at an ingress"
  without mentioning the structural `deploy/tls/` example (which is correctly
  labeled unverified in its own README).
- **Why it matters:** Release documentation contradicts the wave's actual delivery
  and can cause operators to ignore delivered controls or assume unimplemented
  ones exist.
- **Required fix:** Update `docs/RELEASE.md` section 6 to distinguish delivered
  Wave 4 controls (with their single-replica/in-memory and unverified-live caps)
  from still-open items (external OIDC/SAML, multi-customer hosting, live drills).
  Clarify `README.md:253` that no TLS is configured in the manifests and that
  `deploy/tls/` is a structural example.
- **Acceptance check:** No release/README sentence lists delivered Wave 4 controls
  as future work; caps remain explicit.

### PROD4-6 — Low — Verification environment and coverage baseline numbers are stale

- **Where:** `README.md:29-31`, `security/coverage_thresholds.json`,
  `docs/SUPPLY_CHAIN.md:66-67`, `docs/BENCHMARKS.md:12-14`,
  `docs/DRILLS.md:12-14`.
- **Evidence:** `README.md:29` says "Tested in this VM on 2026-12-30 (Linux, ...)"
  while `docs/BENCHMARKS.md` and `docs/DRILLS.md` record Darwin arm64; the Go
  control-plane coverage run here measured `internal/api` 75.19% and `internal/auth`
  89.55%, while `docs/SUPPLY_CHAIN.md:66-67` and
  `security/coverage_thresholds.json` justify thresholds with 74.4% / 87.3%.
- **Why it matters:** Provenance numbers and environment labels should match the
  recorded local run; otherwise readers cannot tell which host/tool produced them.
- **Required fix:** State the actual platform consistently (or label README's
  environment per wave/run), and update the recorded coverage baselines/justifications
  to the latest measured run (or state they are historical baselines with a date).
- **Acceptance check:** Environment statements agree across README/BENCHMARKS/DRILLS;
  coverage baseline values match a recorded `check_go_coverage.py` run.

### PROD4-7 — Low — README onboarding omits the new Wave 4 test/verification commands

- **Where:** `README.md:276-317` (Tests section), `README.md:259` (more-detail links).
- **Evidence:** New Wave 4 scripts and checks (`benchmarks/publish_result.py`,
  `fuzz/run_fuzz.py`, `scripts/chaos_drill.py`, `scripts/scale_benchmark.py`,
  `scripts/check_go_coverage.py`, `scripts/scan_secrets.py`) are documented in
  their own docs, but the README Tests/Quickstart block has no commands for them
  and the "More detail" line does not link `docs/OPERATIONS.md`,
  `docs/SUPPLY_CHAIN.md`, `docs/BENCHMARKS.md`, `docs/DRILLS.md` or
  `releases/benchmarks/README.md` (the top status line links them once).
- **Why it matters:** A new contributor following README alone will not run the
  new gates locally or find the frozen-result verification command.
- **Required fix:** Add a short Wave 4 verification block with exact working
  commands and links to the new docs/frozen result directory.
- **Acceptance check:** README contains runnable commands for publish-check, fuzz,
  secret scan, chaos, scale and Go coverage, matching script arguments.

### PROD4-8 — Low — Historical baseline tables are easy to misread as current after Wave 4

- **Where:** `docs/PRODUCT_CHARTER.md:121-135` (G0-G11),
  `docs/UPSTREAM_MAPPING.md` capability matrix rows 1-11.
- **Evidence:** The charter's G10 says "no public benchmark corpus, comparative
  results, or chaos harness yet" and G11 "Not started", and matrix rows still say
  no persisted planner state, `PatchSpecialist` not wired, no MITM recorder, etc.
  The v2 status note in each document says these are v1.0 baseline snapshots, but
  the gate rows themselves carry no per-row "superseded" pointer.
- **Why it matters:** A reader can quote stale gate/matrix rows as current status
  or miss which Wave 3/4 items changed them.
- **Required fix:** Add an explicit "Wave 4 update" column/note or per-row
  supersession pointers in G10/G11 and the rows touched by Waves 1-4, preserving
  the v1.0 baseline while pointing to the v2 status and caps.
- **Acceptance check:** Current status claims are traceable from each stale row
  to the v2 status block; no row implies Wave 4 features are absent without a cap.

## 3. What was NOT verified

- No full Python test suite run by this critic (only the targeted 103-test run and
  the 49-test subset; the full suite was observed earlier by the orchestrator as
  1061 tests OK before the review artifact caused the new secret-scan failure).
- No GitHub Actions workflow execution; YAML was parsed statically and commands
  were inspected only. `pip-audit`, `govulncheck`, Trivy, Docker image builds,
  Compose/kind, Playwright E2E and live PostgreSQL/pgvector were not run here.
- No live nginx/TLS, backup/restore, retention deletion or key-rotation drill on a
  real host; only documented procedures and local tests/scripts were inspected.
- No independent rerun of `scripts/scale_benchmark.py`/`scripts/chaos_drill.py`
  for this review; recorded numbers were checked for provenance statements and
  structure, not re-measured (timing would vary by host anyway).
- No live GitHub draft-PR idempotency, reference-project baseline, XBOW run, live
  provider/browser or real external tool binary was exercised.

## 4. Verdict

**CHANGES REQUIRED**

Medium findings PROD4-1 through PROD4-5 need fixes before Wave 4 closes. The
implementation and caps are mostly honest; the main issues are stale primary
documentation, incomplete exception-registry wiring, ambiguous frozen-result
provenance, and the secret-scan failure caused by the round-1 security review
artifact.
