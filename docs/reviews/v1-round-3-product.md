# v1.0 round 3 — Product & Open-Source Review (final re-review)

Date: 2026-12-29
Reviewer: independent Product & Open-Source persona (round 3)
Scope: verification of `docs/reviews/v1-round-2-product.md` findings against the current
tree and `docs/reviews/v1-round-2-fixes.md`; docs/links/JSON/version/honesty regression
check. I did not edit source files.

## Rating and verdict

**Rating: 9/10. Verdict: NO FURTHER REQUIRED CHANGES.**

All round-2 Product findings (M-1..M-5) and all listed Lows are fixed in the files, with
one optional Low documentation wording correction noted below (wrong filename in a
comment, not in an executable command). No Blocker, High or Medium issue remains.

## Round-2 Product findings verification

| ID | Finding | Status | Evidence |
|---|---|---|---|
| P2-M-1 | README test command used `npm --prefix console typecheck` | Fixed | `README.md:282` now runs `npm --prefix console run typecheck` (plus `ci`, `test`, `run build`); `console/package.json` defines `typecheck`, `test`, `build` scripts. `npm --prefix console run typecheck` / `npm test` / `npm run build` passed in the fix round (8 tests, rebuild OK). |
| P2-M-2 | `skills/README.md` sign example failed on the all-zero template and claimed any key works | Fixed | `skills/README.md` "Sign and verify" now says `skill sign` requires a key matching the manifest `publisher_public_key` (sign your own pack) and directs the template to `scripts/sign_example_skill.py`. Verified live in a temp dir: script exits 0, signed copy has a real publisher key and `skill.sig`; `skill verify --dir /tmp/r3skill --trust-file /tmp/r3skill.trusted_keys.json` exits 0; template without trust anchor exits 3; `skill sign --help` states the key-matching rule and exit codes. See optional Low note 1 for one comment filename mismatch. |
| P2-M-3 | New-command `--help` omitted exit codes and pause/cancel/resume behavior | Fixed | Checked `python3 -m aegis <cmd> --help`: `remediate` (0/5/3/6), `retest` (0/5/3/1), `prove prepare` (0/5/3/6), `prove execute` (0/5/3/6), `skill sign` (0/5), `skill verify` (0/3/1) show exit-code epilogs; `pause`/`cancel`/`resume` show the control-file description (writes `<out>/.control.json`, scan exits 7 paused / 4 cancelled, resume needs same `--run-id` and `--out`, cancelled run cannot resume). `run --help` shows `--run-id` resume and `--control-file`. README exit notes now include the `3` invalid/denied RoE case for these commands. |
| P2-M-4 | Console browser-verification status contradicted itself | Fixed | `README.md:34` and `console/README.md` "Verified in this environment" now both state the honest partial browser session (login, Dashboard, New run via form with job polled to `DONE`/run `COMPLETED` exit 2, Findings list/detail with automation-only moves hidden, Agent tree after reload, Approvals/Admin render); list what was not verified (approval/remediation/retest submission clicks, other screen sizes, click-coordinate offset in the remote browser tool) and that the engagement-picker refresh fix was built/unit-tested but not re-clicked after rebuild. Matches `docs/reviews/v1-round-1-fixes.md` and `v1-round-2-fixes.md`. |
| P2-M-5 | `THIRD_PARTY_NOTICES.md` named a distroless/alpine control-plane runtime base | Fixed | Notices now list `golang:1.23-bookworm` (build) and `debian:bookworm-slim` (runtime, Debian DFSG), plus `node:22-alpine` / `nginxinc/nginx-unprivileged` for the console image. Matches `deploy/docker/controlplane.Dockerfile:6,14` and `console.Dockerfile:8,15`. |
| P2-L-1 | Malformed bullet in `skills/examples/README.md` | Fixed | Line 7 is a normal single-dash bullet. |
| P2-L-2 | `.gitignore` missed `<out>.trusted_keys.json` | Fixed | `.gitignore:29` adds `*.trusted_keys.json` (alongside `trusted_keys.generated.json`). |
| P2-L-3 | README called skills example "signed"; lab/pinned-sources had v0.1 labels | Fixed | `README.md:300` says "Example unsigned skill-pack template (sign with scripts/sign_example_skill.py)"; `labs/vulnerable_app/app.py`, `labs/vulnerable_app/README.md` and `docs/pinned-sources.lock` say v1.0. |
| P2-L-4 | `console/README.md` test comment named one test file | Fixed | Comment now `node --test tests/*.test.ts`; matches the `test` script (8 tests). |
| P2-L-5 | No sample Prometheus scrape config | Fixed | New `deploy/observability/prometheus-scrape.example.yaml` parses with YAML (`job_name: aegis-controlplane`, `metrics_path: /metrics`, target `aegis-controlplane:8080`) and explains the OTLP split for the worker/CLI; referenced from `deploy/README.md:125`. |

## Regression checks

- Local Markdown links across README, AGENTS, THREAT_MODEL, PRODUCT_CHARTER,
  UPSTREAM_MAPPING, THIRD_PARTY_NOTICES, deploy/README, console/README, skills READMEs,
  examples/README, review-process, LICENSE_DECISION, PROVENANCE, v1-round-2-fixes:
  **20 local links checked, 0 broken**.
- JSON parse: `examples/roe.lab.json`, `skills/examples/aegis-baseline/skill.json`,
  `deploy/observability/grafana-dashboard.json` — **OK**.
- `python3 -m unittest tests.test_deploy_manifests` — **24 tests OK**.
- Version identity remains `1.0.0` (`aegis/__init__.py`, `console/package.json`,
  README title, K8s image tags); no new stale v0.1 product claims found (README intro
  "v1.0 extends the v0.1 core" is historical and accurate).
- Honesty labels preserved: host scope only/no port scope, opt-in evidence encryption with
  plaintext metadata, pure-Python crypto side-channel caveat, sandbox no-seccomp/kernel
  sharing, single-tenant `default` deployment, admin-only `tenant:` token scopes,
  job-lease fencing limitation, Docker/Kubernetes not built or applied, live
  providers/GitHub/Neo4j/browser driver not tested, loopback-fake adapter status.
- README still says 702 Python tests; no new Python test modules were added in round 2
  (Go test `TestNonAdminCannotMintTenantToken` added). If the final verification adds or
  changes Python tests, refresh that number.

## Low / optional notes

1. **`skills/README.md:43` comment names the wrong public-key file.** The comment says
   `scripts/sign_example_skill.py` writes `/tmp/aegis-skill.pub`, but the script actually
   writes `<out>.publisher.pub` (verified: `/tmp/r3skill.publisher.pub`; `skill verify
   --trust-key /tmp/r3skill.publisher.pub` exits 0, while `/tmp/r3skill.pub` does not
   exist). The executable commands (`--trust-file ...trusted_keys.json`) in the same
   block and in `skills/examples/README.md` are correct. Change the comment filename to
   `/tmp/aegis-skill.publisher.pub` next time the docs are touched.
2. **`THIRD_PARTY_NOTICES.md:53-54` duplicates `nginxinc/nginx-unprivileged`** in two
   rows (combined console row and standalone optional static-server row). Cosmetic; merge
   when convenient.
3. Optional: `skills/README.md` could show `--trust-key <out>.publisher.pub` as an
   alternative to `--trust-file`, since the script emits that raw hex file.

## Verdict

**NO FURTHER REQUIRED CHANGES.** Optional Low documentation notes above remain; none
block the v1.0 review loop.
