# v1.0 round 2 — Product & Open-Source Review

Date: 2026-12-29
Reviewer: independent Product & Open-Source persona (round 2)
Scope: verify round-1 Product findings (B1–B2, H1–H4, M1–M6, Low/Notes) against the current
tree; check docs/help/command accuracy, links, licence/provenance ledger, honesty labels,
onboarding and CI instructions. I did not edit source files.

## Rating and verdict

**Rating: 8/10. Verdict: FIX REQUIRED (documentation and CLI help only; no code/trust
defect found).** The v1.0 docs rewrite is substantive and the round-1 blockers/highs are
addressed. Five medium documentation/help gaps remain below and are cheap to fix.

## What I checked

- Local Markdown links in README, THREAT_MODEL, PRODUCT_CHARTER, UPSTREAM_MAPPING,
  THIRD_PARTY_NOTICES, deploy/README, skills READMEs, console/README: **no broken links**.
- JSON parse of `examples/roe.lab.json`, `skills/examples/aegis-baseline/skill.json`,
  `deploy/observability/grafana-dashboard.json`: **OK**.
- `controlplane/go.mod` vs `THIRD_PARTY_NOTICES.md` and `docs/PROVENANCE.md`: module list
  matches (`pgx/v5`, `graphql-go`, `x/crypto` and listed indirects).
- `console/package.json` vs notices: matches.
- Version identity: `aegis/__init__.py` = `1.0.0`, console `package.json` = `1.0.0`, K8s
  image tags `1.0.0`, README title v1.0. Stale `v0.1` text remains only in historical/
  compatibility contexts (listed as Low below).
- CLI `--help` for `scope init`, `run`, `approve`, `remediate`, `retest`, `prove execute`,
  `worker`, `view`, `mcp serve`, `pause`, `cancel`, `resume`: flags and defaults match the
  README command table and quickstarts (including `--key-scheme`, `--store-dsn`,
  `--encrypt-evidence`, `--baseline`, `--control-file`, `--telemetry-endpoint`).
- Skill flow in a temp directory: `scripts/sign_example_skill.py` works and the signed copy
  verifies with its generated trust file. `npm --prefix console test` exits 0.
- Round-table honesty: README/CHARTER/THREAT_MODEL/UPSTREAM_MAPPING state host scope only,
  no port scope, opt-in encryption, pure-Python crypto caveat, sandbox no-seccomp caveat,
  single-tenant control plane, loopback-fake tests for providers/GitHub/Neo4j/OTLP, and
  unbuilt/unapplied Docker/K8s. Good.

## Round-1 findings verified as addressed

- **B1** README rewritten for v1.0 (status table, four quickstarts, command table, exit
  codes, outputs, limits, adapters, tests, layout, licence, links to
  `docs/ARCHITECTURE_V1.md`). Addressed; see M-1/M-4 below for two doc defects inside it.
- **B2** AGENTS, CHARTER, THREAT_MODEL, UPSTREAM_MAPPING, LICENSE_DECISION, PROVENANCE,
  review-process updated; no remaining "no automated fix / not a sandbox / HMAC-only /
  no LLM sees target content" claims found.
- **H1** `THIRD_PARTY_NOTICES.md` added; licence/provenance updated (one Low ledger
  inaccuracy below).
- **H2** `.gitignore` covers `.env`, `.env.*` (except example), `deploy/secrets/`,
  `.tools/`, `node_modules`, `console/dist`, `*.key`, `publisher.key`, `*.publisher.pub`,
  `skill.sig`. Addressed; see L-2 for one missing trust-file pattern.
- **H3** CLI `memory add/search`, `graph export/sync`, `triage`, `plan --llm`, `prove`,
  `remediate`, `retest`, `watch`, `baseline`, `skill`, `mcp serve`, `worker` exist with
  help; console has New run and Users & tokens views. Addressed.
- **H4** ADRs 0010–0013 added; ADR-0004 now carries the v1.0 extension note. Addressed.
- **M1** Console New Run form (operator/admin) and Users & tokens admin view present;
  README Quickstart 4 documents the control-plane/worker/console/API path. Addressed.
- **M2** Version 1.0.0 consistent in package, console, image tags, README. Mostly
  addressed; residual v0.1 text listed as Low.
- **M3** Onboarding sections added and quickstart commands match CLI flags. Mostly
  addressed; CLI help still lacks exit codes (M-3 below).
- **M4** `deploy/README.md` now states Go control plane emits Prometheus `/metrics` +
  logs, no OTLP spans, and to protect `/metrics`. Clarification addressed; sample scrape
  config note still absent (L-5).
- **M5** `skills/README.md` and `skills/examples/README.md` added; data-only, signing and
  trust-anchor rules documented; generated key/trust files largely ignored. Mostly
  addressed; the sign command in `skills/README.md` fails on the shipped template (M-2).
- **M6** Fix record documents a real browser session (login, New run through worker `DONE`
  and run `COMPLETED`, findings list/detail with automation-only moves hidden, agent tree
  after reload, Approvals/Admin rendered), and an engagement-picker refresh fix rebuilt and
  unit-tested. Addressed as a partial check; docs contradict it (M-4).
- Low/Notes: examples README/regeneration note added; review-process updated; README tests
  include control-plane/console smoke; deploy honesty kept; fake-tested labeling present.

## Findings

### Medium

**M-1. README test command fails immediately.**
`README.md:282` gives:
`npm --prefix console ci && npm --prefix console typecheck && npm --prefix console test && npm --prefix console run build`.
`npm --prefix console typecheck` exits 1 with `Unknown command: "typecheck"` (verified).
It must be `npm --prefix console run typecheck` (`npm --prefix console test` happens to
work). A copy-pasted check command in the README should not error.

**M-2. `skills/README.md` sign example fails on the shipped template.**
`skills/README.md:31-32` says "Ed25519 key generated by scope init works; any Ed25519 key
file is accepted" and shows
`python3 -m aegis skill sign --dir skills/examples/aegis-baseline --key aegis.key`.
Running that against a copy of the shipped pack exits 5:
`SKILL_KEY_MISMATCH: manifest publisher_public_key does not match the signing key`
(the template's publisher key is all zeros and `sign_skill` does not update it). The
statement "any Ed25519 key file is accepted" is also wrong for existing manifests. The
following `skill verify --trust-key ...` example then cannot work for the template either.
Fix: document `scripts/sign_example_skill.py` as the way to sign the template (as
`skills/examples/README.md` does), or make `skill sign` bind a zero-key template to the
new key; state that signing requires a key matching `publisher_public_key`.

**M-3. New-command `--help` still omits exit codes, and pause/cancel/resume help lacks
behavior notes.**
Round-1 fix brief (Product M3): "add `--help` text for new commands, including exit codes;
note `run --resume`/pause/cancel behavior in help." `run --help` notes resume, but
`remediate --help`, `retest --help`, `prove execute --help`, `skill verify --help`, and
the pause/cancel/resume help print only flags and the authorized-use epilog. They do not
state exit `0/5/6` (remediate), `0/5/1` (retest), `0/6` (prove), `3` trust-anchor
(skill verify), or that pause/cancel write `.control.json` and make the scan exit `7`/`4`
and that resume needs the same `--run-id`/`--out`. These are only in the README. Add short
descriptions/epilogs to the parsers.

**M-4. Console browser-verification status is self-contradictory.**
`README.md:34` says the React console is "**not clicked through in a browser in this VM**";
`console/README.md:88-92` says "The app was not clicked through in a browser against a live
control plane in this environment"; but `docs/reviews/v1-round-1-fixes.md` rows A-L5/P-M6
and "Console browser check" describe a real browser session (login, New run, findings,
agent tree, approvals, admin) and an engagement-picker refresh fix not re-clicked after
rebuild. Update README and console/README to the honest partial status (what was viewed,
what was not: remediation/retest/approval job clicks, post-rebuild picker recheck, other
screen sizes). (Also raised independently by the Assurance reviewer as M-1.)

**M-5. `THIRD_PARTY_NOTICES.md` control-plane runtime base is wrong.**
`THIRD_PARTY_NOTICES.md:52` lists runtime base as "distroless/alpine base" with licences
"BSD-3-Clause / Apache-2.0 / MIT", but `deploy/docker/controlplane.Dockerfile:14` uses
`debian:bookworm-slim`. The ledger should name the real base image(s) and licence (Debian
DFSG / package licences) used by the Dockerfile, or the Dockerfile should match the ledger.

### Low / optional notes

- **L-1. Malformed bullet in `skills/examples/README.md:7`**: `- - \`aegis-baseline/methodology.md\``
  (double dash).
- **L-2. Gitignore misses generated trust files.** `.gitignore:28` ignores
  `trusted_keys.generated.json` and `skills/examples/**/trust.json`, but
  `scripts/sign_example_skill.py` writes `<out>.trusted_keys.json`; `skills/README.md`
  says "Private keys and trust files are git-ignored." Add `*.trusted_keys.json` (and
  consider `*.pub` only under skills if intended). Public keys only, so low risk.
- **L-3. Residual v0.1 labels**: `README.md:300` calls `skills/` an "Example signed
  skill-pack template" while it is unsigned (see README line 258 and skills README);
  `labs/vulnerable_app/app.py:1`, `labs/vulnerable_app/README.md:3`, and
  `docs/pinned-sources.lock:2,5` still say v0.1. Cosmetic.
- **L-4. `console/README.md:14`** comment says `npm test # node --test tests/lifecycle.test.ts`
  but the script runs `tests/*.test.ts` (8 tests). Cosmetic.
- **L-5. Prometheus scrape example (residual of round-1 M4).** `deploy/README.md` now
  explains the split correctly, but round-1 M4 also asked for "a sample Prometheus scrape
  config note"; there is no `scrape_configs` example in `deploy/observability/` and
  `deploy/README.md` only says "scrape the control plane with Prometheus". Add a short
  YAML snippet for the control-plane `/metrics` target (and note the collector for OTLP).

## Optional notes (not required)

- `skill sign` CLI output/help could note it writes only to the pack manifest and requires
  the manifest publisher key to match; `scripts/sign_example_skill.py` is the template path.
- Consider linking `skills/README.md`, `examples/README.md`, and ADRs 0010–0013 from the
  README "More detail" line (skills/README is already linked in the body via anchors? It is
  mentioned but not linked; the layout block could link them).
- `README.md` still says "702 Python tests OK"; the orchestrator should refresh this number
  if tests are added during round 2.
