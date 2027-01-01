# Cerebrus — AEGIS supply chain, fuzzing and compatibility policy

Date: 2026-12-30. Scope: V2-14 (adversarial, compatibility and supply-chain
testing). This policy defines what fails a change and how exceptions are
recorded. It does not claim a live CI run: GitHub Actions, pip-audit,
govulncheck, Trivy and Docker image scans were **not run in this VM** and stay
**unverified** until CI runs them.

## 1. Fuzz targets, corpora and crashes

- `fuzz/corpora/` holds versioned seed corpora (`corpus_version: 1`) for URL and
  scope canonicalization (`url_scope`), MCP JSON-RPC parsing (`jsonrpc`),
  evidence bundle manifests (`manifest`) and signature/AEAD parsing (`crypto`).
- `fuzz/run_fuzz.py` is stdlib only. It replays every `fuzz/crashes/*.json`
  record, runs all seed cases, then mutates seeds with a deterministic PRNG for
  a bounded time and case count. Any unexpected exception is written to
  `fuzz/crashes/crash-<hash>.json` and exits non-zero.
- Go seed fuzz tests live in `controlplane/internal/api/fuzz_test.go` and
  `controlplane/internal/auth/fuzz_test.go`. Normal `go test ./...` runs their
  seed corpora; CI also runs bounded `-fuzz` time.
- CI bounded run: `python3 fuzz/run_fuzz.py --seconds 30` plus short Go
  `-fuzztime` runs. Scheduled runs use a longer budget (see
  `.github/workflows/security.yml`).
- A crash record is never deleted to make CI pass. Fix the defect, add a
  regression test, and keep the record so CI replays it. Scope and MCP targets
  fail closed by returning `None`/`ScopeResult`/JSON-RPC error objects and do
  not raise documented error types; therefore any uncaught `Exception` in a
  target is an unexpected crash and is recorded. `RecursionError` from parsed
  JSON/MCP input is handled as interpreter resource-limit exhaustion, not a
  crash. Tests cover both malformed inputs that return without a crash and an
  unexpected `RuntimeError` that writes a crash record.

## 2. Severity policy and exception registry

`security/exception_registry.json` records allowed exceptions with required
fields: `id`, `rule`, `path`, `reason`, `owner`, `expires` (YYYY-MM-DD) and
`scope` (`secret-scan` or `image-scan`). `scripts/check_exceptions.py` validates
the registry, fails closed on a missing/malformed/expired entry, and generates
the Trivy ignorefile from active `image-scan` entries
(`--trivy-ignore-out`). `security/trivyignore.txt` is documentation only and is
not consumed by CI. The registry does **not** suppress dependency findings:
Python and Go dependency scans have no exception bypass (fix or pin the
package).

Default fail conditions:

| Control | Fails on | Exceptions | Where |
|---|---|---|---|
| Secret scan | any finding (`count > 0`), invalid/expired registry | active `secret-scan` registry entries (exact path + rule, with expiry) | `scripts/scan_secrets.py`, `security.yml` `secret-scan` |
| Python dependencies | any known vulnerability in audited pins (stricter than a minimum high/critical severity; no bypass) | none; fix or pin | `pip-audit -r security/audit-requirements.txt` |
| Go dependencies | any vulnerability reachable by govulncheck (no bypass) | none; fix or pin | `govulncheck ./...` in `controlplane` |
| Container images | HIGH or CRITICAL image vulnerabilities | active `image-scan` registry entries rendered to a generated ignorefile | Trivy image scan in `ci.yml` `images` and `security.yml` `image-scan` |

`security/audit-requirements.txt` pins the optional/test-only Python packages
(`cryptography`, `psycopg`). The Python core has no runtime dependencies. The
active registry entries are `SEC-001` (synthetic PEM header string in
`tests/test_redaction.py`) and `SEC-002` (a synthetic reproduction string quoted
in `docs/reviews/v2-wave-4-round-1-security.md`), both expiring 2027-12-31; no
image-scan exceptions are active.

The scanner is stdlib only. It masks matched values and scans every non-binary
file regardless of extension (so `.pem`, `.key`, `.p12`, `.crt` and extensionless
files are covered), skipping generated directories (`node_modules`, `.git`,
caches, `dist`) and NUL-byte binaries. It allowlists only exact documented
synthetic test values, never substrings such as `example` or `sample`; other
exceptions require a path/rule entry in the registry. A bare Markdown mention of
a PEM header does not match: the `private-key` rule requires the header on its
own line as in a real PEM block.

## 3. Race and coverage gates

In `controlplane`:

- `go test -race -count=1 ./...` must pass (`go-race` job in `ci.yml`).
- `go test -coverprofile=... ./...` plus
  `python3 scripts/check_go_coverage.py` gates critical packages against
  `security/coverage_thresholds.json`:

| Package | Minimum | Why |
|---|---|---|
| `aegis-controlplane/internal/auth` | 80% | Password hashing, token hashing, RBAC, scopes and TOTP MFA are security-critical; observed local baseline is 87.7% (2026-12-30). |
| `aegis-controlplane/internal/api` | 70% | REST, SSE ticket, GraphQL and RBAC handlers enforce tenant and role boundaries; observed local baseline is 75.1% (2026-12-30). |

A missing package in the profile fails closed. Threshold changes require a
justification update in the same pull request. PostgreSQL store SQL is exercised
by the Python PostgreSQL CI job, not by the local Go memory store; the store
package is not gated locally to avoid a misleading low threshold.

## 4. Upgrade and compatibility policy

- `tests/fixtures_compat/` holds frozen old-release inputs. Every release must
  keep `tests/test_compat_upgrade.py` passing against them:
  - `v1_signed_bundle/` is a v1.0-format evidence bundle signed with the legacy
    tagged `hmac-sha256` format (synthetic test-only key, not a secret). It must
    verify, reject a wrong key and reject tampering.
  - `v1_state/` holds v1.0 finding and run documents without Wave 3 planner
    fields. They must load in current models and round-trip through the store.
  - `wave3_proof_harness.json` is a pre-Wave-4 `proof.harness` payload without
    `contract_version`. V3 Wave 1 bumped the contract to
    `contract_version == "aegis-proof-v2"` (with `max_proof_level` and
    `impact_capable` metadata); versionless payloads, older `aegis-proof-v1`
    payloads and unknown versions fail closed with
    `PROOF_CONTRACT_VERSION_INVALID` and are not re-verified under the new
    contract. The compatibility fixture test pins the versionless case and the
    proof contract tests pin v2 plus rejection of stale/unknown versions. Under
    v2 the four investigation harnesses are non-impact-capable and their
    `IMPACT_DEMONSTRATED` claims fail closed; only pinned `proof.lab_demo`
    currently reaches impact.
- Do not edit an old fixture to make a new release pass. When a format changes,
  add a new fixture and keep verifying the previous one.
- Generated fixtures contain no real target data, keys or secrets.
- The release checklist (`docs/RELEASE.md`) should run this fixture suite before
  tagging. This policy is tested locally; release-tag execution remains a CI /
  real-host step.

## 5. Local evidence and unverified items

Verified locally on 2026-12-30:

- `python3 fuzz/run_fuzz.py --seconds 0.2 --max-cases 200` — exit 0, no crashes
  (Python 3.13 interpreter).
- `python3 scripts/scan_secrets.py` — 0 findings on the working tree.
- `python3 scripts/check_exceptions.py` — registry valid (active entries: 2).
- `python3 scripts/check_go_coverage.py --profile ...` — passes with the
  thresholds above (observed local run: api 75.1%, auth 87.7%; threshold values
  stay at 70% / 80%).
- `go test ./...` including the new Go seed fuzz tests, `go vet ./...`,
  `go build ./...` and `go test -race -count=1 ./...` — all pass locally.
- Short local Go native `-fuzz` runs for `FuzzQueryDepth`, `FuzzEffectiveRole`
  and `FuzzGraphQLHandler` passed without crashes.

**Not verified here:** GitHub Actions workflow runs, longer CI Go `-fuzz`
runs, `pip-audit`, `govulncheck`, Trivy image scans, Docker
image builds, PostgreSQL/pgvector and live services. These stay labeled
unverified until CI or a real host runs them. No result here claims production
readiness or parity with the four reference projects.
