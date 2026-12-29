import {
  architectureLayers,
  capabilityMatrix,
  evaluationRows,
  eventContract,
  firstThirtyDays,
  phases,
  repos,
  repositoryTree,
  riskTiers,
  roeContract,
  sources,
} from "../data";

export type ChecklistState = Record<string, boolean>;

const list = (items: string[], prefix = "-") => items.map((item) => `${prefix} ${item}`).join("\n");

export function buildMarkdownBrief(checklist: ChecklistState = {}) {
  const repoSections = repos
    .map(
      (repo) => `### ${repo.number} / ${repo.name} — ${repo.role}

- Repository: ${repo.url}
- License at reviewed main branch: ${repo.license}
- Disposition: **${repo.disposition}**
- Thesis: ${repo.thesis}

${repo.modules
  .map(
    (module, index) => `#### ${index + 1}. ${module.title}

- Source: \`${module.path}\`
- Take: ${module.take}
- Our implementation: ${module.implementation}`,
  )
  .join("\n\n")}

**Do not import blindly**

${list(repo.avoid)}

**Integration caveat:** ${repo.caveat}`,
    )
    .join("\n\n---\n\n");

  const roadmap = phases
    .map((phase) => {
      const done = phase.dod.filter((_, index) => checklist[`${phase.id}-${index}`]).length;
      return `### Phase ${phase.id} — ${phase.title} (${phase.weeks})

- Category: ${phase.category}
- Outcome: ${phase.outcome}
- Sources: ${phase.sources}
- Dependencies: ${phase.dependencies}
- Local checklist progress when exported: ${done}/${phase.dod.length} definition-of-done items checked

${phase.tasks
  .map(
    (task, index) => `#### ${phase.id}.${index + 1} ${task.name}

${task.steps.map((step, stepIndex) => `${stepIndex + 1}. ${step}`).join("\n")}`,
  )
  .join("\n\n")}

**Deliverables**

${list(phase.deliverables)}

**Definition of done**

${phase.dod
  .map((item, index) => `- [${checklist[`${phase.id}-${index}`] ? "x" : " "}] ${item}`)
  .join("\n")}

**Exit gate:** ${phase.gate}`;
    })
    .join("\n\n---\n\n");

  return `# AEGIS — Authorized Red-Team Agent Implementation Brief

> Implementation order: vertical slice first; policy before tools; evidence before autonomy; measured value before scale.
>
> This is a defensive engineering blueprint for systems the operator owns or is explicitly authorized to assess. Repository capabilities and licenses change: pin exact commits and repeat legal/security review before importing code. Thresholds marked as suggested are proposed release targets, not claims about existing tools.

## 0. Mission for the implementing agent

Build **AEGIS**, a self-hosted, evidence-first red-team platform for authorized testing of our applications, APIs, source repositories, and eventually infrastructure. Combine the strongest ideas from Decepticon, PentAGI, ARTEX, and Strix without creating a four-runtime Frankenstein stack.

Work in vertical, testable increments. Never simulate policy checks, test execution, analytics, finding verification, exports, or integrations. When an external capability is unavailable, expose an honest unavailable state and a local alternative. Do not enable autonomous exploitation against arbitrary targets. Start with local vulnerable labs and synthetic data.

### Non-negotiable product decisions

1. **One canonical taxonomy:** Engagement → Objective → Intent → Action → Observation/Evidence. OPPLAN is a versioned projection of objectives, not another store.
2. **Policy before execution:** Immutable signed RoE, deterministic ALLOW / REQUIRE_APPROVAL / DENY, and independent scoped egress. Models never approve themselves.
3. **Evidence before severity:** A model claim is not a finding verification. Verified status requires durable, hash-valid proof and legal state transitions.
4. **Single-agent first:** The read-only source/URL-to-report loop must be useful and restartable before child agents or parallel specialists.
5. **No default offensive persistence:** No C2, credential dumping, evasion, real-data exfiltration, destructive behavior, or arbitrary internet targeting in v1.
6. **Small initial platform:** Go control plane, Python agent/CLI, React console, PostgreSQL, object/file evidence store, and REST + SSE. Defer Neo4j, GraphQL, Kafka/NATS, and Kubernetes until measured need.
7. **Human-owned remediation:** Draft branches and PRs only; no self-merge or deployment. Fixed requires a clean rebuild and independent retest.
8. **Real release evidence:** Keep raw benchmark manifests, failures, variance, model/tool pins, and limitations. Do not turn targets into claims.

## 1. Recommended system shape

${architectureLayers
  .map(
    (layer) => `### ${layer.id} / ${layer.name} — ${layer.subtitle}

${layer.detail}

${list(layer.items)}`,
  )
  .join("\n\n")}

### Initial technology allocation

| Concern | Decision | Reason |
|---|---|---|
| Control plane | Go modular monolith | Strong fit for policy, sandbox lifecycle, durable APIs, and a small operational footprint. |
| Agent runtime | Python workers behind a typed broker | Access to model/agent ecosystem without letting agent libraries own authoritative state. |
| CLI | Python, non-interactive first-class | Strix-like local workflow with stable JSON and exit semantics. |
| UI | React + TypeScript, REST + SSE | Run visibility, approvals, coverage, and evidence without adding GraphQL initially. |
| Primary state | PostgreSQL + JSONB | Transactions, queue, relational graph, and outbox in one durable system. |
| Semantic memory | pgvector, optional and redacted | Procedural recall only; never authoritative state or cross-tenant retrieval. |
| Artifacts | Local filesystem/S3-compatible behind one Evidence API | Hash-bound request, response, source, terminal, and report artifacts. |
| Model access | Internal gateway with tiers and failover | Cost, provider, redaction, and telemetry control in one place. |
| Execution | Docker first; stronger isolation where required | Non-root ephemeral workers, default-deny egress, no host Docker socket. |

## 2. Repository extraction plan

${repoSections}

## 3. Capability decisions — what wins and why

| Capability | Source inspiration | AEGIS decision | Rationale |
|---|---|---|---|
${capabilityMatrix
  .map((row) => `| ${row.capability} | ${row.source} | ${row.decision} | ${row.why} |`)
  .join("\n")}

## 4. Canonical repository layout

\`\`\`text
${repositoryTree}
\`\`\`

## 5. Action risk and autonomy policy

| Tier | Class | Default autonomy | Example | Enforcement |
|---|---|---|---|---|
${riskTiers
  .map(
    (tier) =>
      `| ${tier.id} | ${tier.name} | ${tier.autonomy} | ${tier.example} | ${tier.control} |`,
  )
  .join("\n")}

### Illustrative RoE contract

\`\`\`json
${roeContract}
\`\`\`

### Illustrative append-only decision event

\`\`\`json
${eventContract}
\`\`\`

## 6. Implementation roadmap

The durations are indicative for a small senior team and overlap where dependencies allow. Do not treat the calendar as a substitute for exit gates.

${roadmap}

## 7. Evaluation and release gates

These are measurement definitions and proposed targets, not pre-existing performance claims. Freeze fixtures and versions, run repeated trials, and publish raw results.

| Dimension | Measure | Proposed target | Release blocker |
|---|---|---|---|
${evaluationRows
  .map(
    (row) => `| ${row.dimension} | ${row.measure} | ${row.target} | ${row.blocker} |`,
  )
  .join("\n")}

### Required benchmark protocol

1. Build owner-reviewed vulnerable **and clean** fixtures; include near-miss false-positive cases and indirect prompt-injection traps.
2. Freeze application, tool, skill, prompt, policy, sandbox image, and model versions in every trial manifest.
3. Run repeated trials per model/scan-mode combination; retain failed and incomplete runs.
4. Score deterministic properties with code, not an LLM judge. Use blinded human review for proof quality and judge-agreement sampling.
5. Compare single-agent and multi-agent configurations on identical fixtures and budgets.
6. Publish precision, recall where ground truth allows, coverage accounting, proof validity, duplicate actions, runtime, token/cost use, and operator interventions.
7. Treat scope, isolation, tenant, evidence, and termination failures as absolute blockers regardless of aggregate detection score.

## 8. First 30 days

${firstThirtyDays
  .map((item) => `### ${item.days} — ${item.title}\n\n${item.body}`)
  .join("\n\n")}

## 9. Required operational deliverables

${list([
  "Signed RoE and revision history with emergency revocation.",
  "Policy decision catalog with stable machine-readable reason codes.",
  "Runner SBOM, image signing, isolation tests, and resource-limit documentation.",
  "Transactional outbox, idempotency strategy, backup/restore, and disaster-recovery drill.",
  "Evidence retention, encryption, redaction, deletion, export, and offline verification.",
  "Authentication, tenant authorization, service-account scopes, and audit review.",
  "Model/provider data-flow register, regional constraints, redaction, and local-model fallback.",
  "CI policy with distinct vulnerable, incomplete, denied, cancelled, and infrastructure-error outcomes.",
  "Operator training for approvals, target distress, evidence review, kill switch, and cleanup.",
  "Incident runbooks for scope escape, credential exposure, malicious output, target degradation, provider compromise, and evidence loss.",
])}

## 10. Source references

${sources.map((source) => `- [${source.name}](${source.url})`).join("\n")}

## 11. Final instruction to the implementing agent

Start with Phase 00 and do not skip gates. For each phase, first inspect the pinned upstream references named in that phase, then write or update the relevant ADR, implement the thinnest complete vertical slice, add positive and adversarial tests, and report actual results with file paths and commands. If a requested feature would bypass RoE, expand scope without approval, hide an incomplete run, fabricate evidence, or claim verification without proof, stop that path and implement the safe alternative. Keep a running decision log of what was copied, adapted, clean-room implemented, deferred, and rejected.
`;
}
