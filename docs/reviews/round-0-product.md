# Round 0 — Product & Open-Source Review (plan)

Reviewer: Product & Open-Source panel. Scope: `docs/ARCHITECTURE_MVP.md`, `aegis/models.py`, root `README.md`, and the brief (`roadmap-app/src/data.ts`, `roadmap-app/src/utils/brief.ts`).

## 1. Verdict

The plan is a sound, honest vertical slice. It keeps the brief's core order (policy before tools, evidence before severity, single agent before swarm) and does not overpromise LLM autonomy. It is **not yet ready to present as "combines Decepticon + PentAGI + ARTEX + Strix"** and it does not deliver "find and fix" yet: v0.1 has no remediation flow. Both facts must be visible in the README, not only in an ADR. The plan also leaves first-run UX (creating a RoE and signing key) and the out-of-band approval command undefined.

## 2. Findings

1. **BLOCKER — Product identity conflicts across the repo.** Root `README.md` says "Cerebrus / Autonomous Hacking Agent for Red Team". The brief and code say AEGIS. The repo is `knarayanareddy/Cerebrus`. "Autonomous Hacking Agent for Red Team" contradicts the brief's authorized, non-destructive, human-owned framing and is a reputational and safe-harbor risk.
   - Required: one sentence that fixes the naming ("Cerebrus — AEGIS v0.1 core; an authorized, evidence-first red-team tool"). Remove "autonomous hacking agent" from README and CLI help. State "for systems you own or have explicit written authorization to assess" in README and `--help`.

2. **HIGH — "Find and fix" is half-claimed.** The brief asks for a tool that finds and fixes app vulnerabilities. v0.1 implements detection, independent verification, reports and exit codes. Remediation, patches, draft PRs and clean retest (Phase 08) are deferred. README must say this in a "Status / what works / what is deferred" table, and `run-manifest.json.limitations` must say "no automated fix; remediation is manual".

3. **HIGH — "Combines the four projects" is only partly true in code.** Mapping against the brief's capability matrix:
   - Decepticon: fresh-context specialists, ticket taxonomy — in. OPPLAN revisions, skills packs, tiered model routing — deferred.
   - PentAGI: supervisor loop/budget — in. Durable queue/workers, memory, REST/GraphQL — deferred (SQLite + reset-safe resume only).
   - ARTEX: deterministic gate, egress re-check, evidence hashes, offline bundle verify, finding lifecycle, proof levels, coverage ledger — in (clean-room). Linked exploration graph and traffic proxy — deferred.
   - Strix: CLI, SARIF/JSON/MD, loopback viewer, headless exit codes — in. Browser/Python/terminal sessions, agent tree, MCP — deferred.
   - Required: `docs/UPSTREAM_MAPPING.md` (or a README table) with one row per brief capability: `adopted in v0.1 / deferred / rejected`, file path, and upstream inspiration. README must say "implements patterns from", not "combines" or "is a drop-in replacement".

4. **HIGH — Licence and provenance files are not guaranteed deliverables.** Phase 00 requires `PRODUCT_CHARTER.md`, `THREAT_MODEL.md`, `LICENSE_DECISION.md`, `pinned-sources.lock`, and an attribution/provenance ledger. The plan asks for four of these but not a root `LICENSE`, not a provenance ledger, and not the actual commit pins.
   - Required: root `LICENSE` (proposed: Apache-2.0; it is compatible with reusing patterns from Apache-2.0 and MIT projects and the code is clean-room, not AGPL-derived). `docs/LICENSE_DECISION.md` must state: no code copied from ARTEX (AGPL-3.0), Decepticon, PentAGI or Strix; ideas and interface semantics only; PentAGI's separate EULA reviewed and not relied on; Decepticon Apache-2.0 / Strix Apache-2.0 attribution if any code or text is copied later. `docs/pinned-sources.lock` must record repo URL, licence, and the commit SHA that was reviewed. If a SHA cannot be resolved now, write `commit: UNPINNED — must resolve before any code import` and do not pretend it is pinned. Add `docs/PROVENANCE.md` ledger: one row per module with inspiration and "clean-room" status; state that `docs/ARCHITECTURE_MVP.md` and the brief synthesized upstream docs.

5. **HIGH — First-run developer experience is incomplete.** The CLI section defines `scope approve`, but there is no command to create a draft RoE or generate a signing key, so a new user cannot run the quickstart without hand-writing nested JSON and guessing the HMAC format. `schemas/roe.schema.json` helps only if an example is also shipped.
   - Required: `python -m aegis scope init --out draft.json --key keyfile [--include ...] [--url ...] [--source-asset ...]` (generates key if absent, mode 0600; writes DRAFT RoE with a valid default window) or an equivalent shipped `examples/roe.lab.json` + documented key generation command. A 5-command quickstart in README must be copy-paste runnable.

6. **HIGH — Out-of-band approval has no CLI contract.** Item 8 of the scope lists an `approve` command, but the CLI section defines no syntax. R2/R3 tools are not in v0.1's tool set, but `REQUIRE_APPROVAL` is a core outcome, and the brief requires attributable approvals. Undefined CLI creates dead documentation.
   - Required: either define `python -m aegis approve --store <db> --action-id <id> --approved-by <id> [--strength standard|strong] [--ttl 900]` and test it, or explicitly write "approval CLI: deferred; approvals are created via `ActionBroker.create_approval` only" in README and remove `approve` from the scope list.

7. **MEDIUM — Repo hygiene and secret handling.** No `.gitignore` rule is planned for run output (`out/`), SQLite files, evidence bundles, or signing keys. The operator key is the trust root; committing it would be a real incident. The brief's ZIP and `.cloud-attachments/` must not be committed.
   - Required: `.gitignore` covers `out/`, `*.db`, `*.sqlite*`, `keyfile`, `*.key`, `.cloud-attachments/`, `__pycache__/`. README warns: keep keys out of git, rotate on leak. Evidence bundle instructions note raw evidence may contain secrets.

8. **MEDIUM — CI story is claimed in the brief's Phase 09 but unproven.** v0.1 ships SARIF and exit codes, which is good. But there is no CI example and no documented baseline/suppression workflow. The user asked for a tool developers can use.
   - Required: README section "Use in CI" with a minimal GitHub Actions snippet that runs the lab/scan, uploads `findings.sarif`, and uses exit codes (2 = confirmed findings, 3 = policy denial, 1 = infra error). State that baseline suppression is deferred. Do not imply "green" on an error run: document that exit 1/3/4/5 must fail the job.

9. **MEDIUM — Honesty of report and severity language.** Static rules produce OBSERVED findings; the verifier re-runs deterministic checks and reaches REPRODUCED. That is not an exploit demonstration and not IMPACT_DEMONSTRATED. Severity comes from a fixed rule table without environmental context.
   - Required: `report.md` and README say: "deterministic static rules and passive HTTP checks; no exploit payload, no auth testing, no business-logic testing, no LLM; severity is a rule default and needs human triage; proof levels above REPRODUCED are not produced in v0.1". Also state the model gateway is an inert adapter with no configured provider.

10. **MEDIUM — Viewer contract lacks product-safe details and tests.** `view` should bind only 127.0.0.1, use a random token, never print evidence raw secrets by default (show redacted evidence only), and have a test for 403 without token + non-loopback bind refusal.
    - Required: state these in README; add e2e/unit test for 403. Default HTML must show redacted content only.

11. **MEDIUM — Gate status must be visible.** The brief has gates G0–G11. v0.1 covers a slice of G0–G5 and part of G6/G9. Claiming nothing is honest; claiming implicitly is not.
    - Required: `docs/PRODUCT_CHARTER.md` includes a phase/gate table: `G0–G5: partial (v0.1 scope below); G6–G11: not started`. List v0.1 non-goals: no persistence/C2/exploitation, no internet-wide discovery, no C2/credential dumping, no production targets, no self-merge.

12. **LOW — Lab fixture key may be caught by the secret redactor and confuse readers.** `sk-lab-not-a-real-key-0123456789` is deliberately fake but matches the OpenAI-style pattern.
    - Required: name it clearly in lab README as synthetic; expected finding may show `[REDACTED]` in evidence; test should assert redaction occurs, not leak the raw key into `report.md`.

13. **LOW — Deferred features must not appear as options or docs.** Slash-commands like `watch`, `pause`, `retest`, `completion-check`, MCP, `scope validate`, graph/Neo4j, Postgres, Go service are in the brief. README's "Not in v0.1" list must name them explicitly so users do not file bugs against a promise.

## 3. Required docs and UX checks the implementation must pass

- [ ] Root `README.md`: one-paragraph what/why, authorization notice, status table (works / deferred), quickstart of at most 5 shell commands that succeed from a clean checkout, exit-code table, CI snippet, security notes (keys, raw evidence), licence, links to `docs/`, and how to run tests.
- [ ] Root `LICENSE` exists and matches `docs/LICENSE_DECISION.md`.
- [ ] `docs/PRODUCT_CHARTER.md`: first user, authorized asset classes, testing windows, approver roles, explicit v1 non-goals, gate table.
- [ ] `docs/THREAT_MODEL.md`: trust boundaries (UI/CLI, control plane, policy gate, egress, runner, evidence store, target, model gateway) and abuse cases (scope escape, DNS rebinding, redirect, approval replay, evidence tampering, prompt injection into static-rule output, runaway cost, secret leakage, key theft).
- [ ] `docs/LICENSE_DECISION.md` + `docs/pinned-sources.lock` + `docs/PROVENANCE.md` agree with each other.
- [ ] `docs/UPSTREAM_MAPPING.md` maps brief capabilities to `adopted / deferred / rejected` with file paths.
- [ ] `python -m aegis --help` and every subcommand's `--help` shows a one-line authorized-use warning. Errors go to stderr, machine JSON to stdout.
- [ ] CLI invalid input exits 5 with a clear message; no traceback.
- [ ] README states "no automated remediation in v0.1" and "no LLM required".
- [ ] Docs do not contain words: "autonomous hacking", "undetectable", "bypasses EDR", "guaranteed", "enterprise-grade", "drops into your pipeline".
- [ ] `.gitignore` covers output, databases, keys, attachments.

## 4. Acceptable to defer if clearly documented

- Remediation / patch generation / draft PRs / retest automation (Phase 08).
- LLM-backed specialists, tiered routing with real providers, semantic memory, pgvector.
- Postgres/Go control plane, queues, Neo4j, GraphQL, dashboards, OTel.
- R2/R3 tools (active validation, proof validation) and their CLI approval workflow, provided the gate and reason codes exist and are tested.
- Browser, terminal, Python sessions; MCP; skills packs; signed skill manifests.
- SARIF baseline suppression, watch mode, pause/resume CLI commands (API-level resume is enough if documented).
- Multi-tenant auth and service accounts; encryption at rest (note evidence store is plaintext on disk in v0.1).
- Continuous retests and rollout tiers.

Anything deferred must appear in README's "Deferred" list in the same words used here; no silent gaps.
