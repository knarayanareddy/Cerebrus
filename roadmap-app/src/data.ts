export type RepoKey = "decepticon" | "pentagi" | "artex" | "strix";

export type RepoProfile = {
  key: RepoKey;
  name: string;
  owner: string;
  number: string;
  url: string;
  license: string;
  licenseTone: "permissive" | "copyleft" | "conditional";
  role: string;
  thesis: string;
  disposition: string;
  color: string;
  modules: { title: string; path: string; take: string; implementation: string }[];
  avoid: string[];
  caveat: string;
};

export const repos: RepoProfile[] = [
  {
    key: "decepticon",
    name: "Decepticon",
    owner: "BitterSecurity",
    number: "01",
    url: "https://github.com/BitterSecurity/Decepticon",
    license: "Apache-2.0",
    licenseTone: "permissive",
    role: "Operation design + specialist execution",
    thesis:
      "Use its operation-plan mindset, fresh-context specialists, skill packs, model tiers, persistent terminals, and on-demand operational workloads. Treat it as the tactical execution reference—not the root platform.",
    disposition: "ADAPT PATTERNS + REUSE PERMISSIVE MODULES",
    color: "#ff6b4a",
    modules: [
      {
        title: "Versioned OPPLAN",
        path: "docs/agents.md · plan/opplan.json · plan/roe.json",
        take: "Separate the operator-approved Rules of Engagement from the machine-generated operation plan. Objectives own dependencies, state, evidence refs, blockers, and revision history.",
        implementation:
          "Make OPPLAN a projection over canonical Objective rows, not a second database. A scope revision invalidates affected objectives and requires re-approval.",
      },
      {
        title: "Fresh-context specialist roster",
        path: "docs/agents.md",
        take: "Start each objective with only its RoE, objective, and selected evidence. Persist knowledge outside the chat context to avoid accumulated noise and hidden state.",
        implementation:
          "Implement Orchestrator, Recon, Code Auditor, Web Tester, Verifier, Remediator, and Reporter first. Add domain specialists only behind capability packs.",
      },
      {
        title: "Persistent interactive terminals",
        path: "Kali sandbox · tmux session model · events.jsonl",
        take: "Long-running and interactive tools need durable sessions, prompt detection, bounded output, cancellation, and recordings—not one-shot shell calls.",
        implementation:
          "Put a session broker inside the sandbox. Return cursor-based output chunks and retain a redacted asciicast plus hashes as evidence.",
      },
      {
        title: "Tiered model routing",
        path: "docs/models.md · LiteLLM routing",
        take: "Map reasoning-heavy roles to HIGH, execution to MID, and retrieval or summarization to LOW. Resolve fallback chains from available credentials.",
        implementation:
          "Add per-role token ceilings, cost ceilings, provider circuit breakers, retry classification, and a no-network local-model profile.",
      },
      {
        title: "Skills + dynamic workloads",
        path: "packages/decepticon/decepticon/skills/**/SKILL.md · docs/architecture.md",
        take: "Version methodology as testable skill manifests and start heavyweight tools only when a plan capability requires them.",
        implementation:
          "Sign skill packs; declare required tools, permissions, network class, compatible runners, and regression fixtures. Never let skill text widen RoE.",
      },
    ],
    avoid: [
      "Do not make post-exploitation, persistence, C2, or lateral movement default capabilities. Ship them, if ever, as separately approved lab-only packs.",
      "Do not copy the dual-homed graph-service pattern blindly. Prefer one authenticated evidence broker over a database reachable from the target network.",
      "Do not mix the released Python runtime and source-preview Rust runtime assumptions. Pin an exact commit and document the chosen runtime.",
    ],
    caveat:
      "Its breadth is valuable, but breadth is not the MVP. Preserve the operation model while narrowing the first release to authorized application and infrastructure validation.",
  },
  {
    key: "pentagi",
    name: "PentAGI",
    owner: "vxcontrol",
    number: "02",
    url: "https://github.com/vxcontrol/pentagi",
    license: "MIT + separate EULA",
    licenseTone: "conditional",
    role: "Durable workflows + memory + supervision",
    thesis:
      "Use its production platform connective tissue: Go services, durable task workers, semantic memory, broad model providers, execution monitoring, planning, reflection, and observability.",
    disposition: "USE AS PLATFORM REFERENCE / POSSIBLE SKELETON",
    color: "#b8ef62",
    modules: [
      {
        title: "Durable execution hierarchy",
        path: "backend/docs/flow_execution.md · FlowWorker / TaskWorker / SubtaskWorker",
        take: "Persist work at every level, make workers restartable, and refine future steps after each result instead of keeping a plan only in model context.",
        implementation:
          "Unify this with OPPLAN and ARTEX intents as Engagement → Objective → Intent → Action. Do not ship three competing workflow taxonomies.",
      },
      {
        title: "Mentor + Reflector supervision",
        path: "Execution monitor · Adviser · Planner · Reflector",
        take: "Detect repeated calls, stalls, invalid tool output, and lack of progress. A supervisor proposes a course correction; hard limits terminate safely.",
        implementation:
          "Fingerprint normalized actions, track novel evidence per turn, cap identical calls, and record every intervention. Begin with conservative limits and tune from traces.",
      },
      {
        title: "Postgres + semantic memory",
        path: "PostgreSQL + pgvector · pkg/csum · Memorist",
        take: "Persist commands, results, summaries, and reusable lessons. Retrieve memories by task and asset, with provenance and tenant boundaries.",
        implementation:
          "Start with SQL and JSONB; enable pgvector for sanitized procedural memory. Never retrieve secrets, raw evidence, or another tenant's run into a prompt.",
      },
      {
        title: "Provider and search abstraction",
        path: "backend/pkg/providers · backend/pkg/tools/searchers",
        take: "Hide provider-specific behavior behind one tool/model contract and support local or OpenAI-compatible endpoints.",
        implementation:
          "Normalize streaming, tool calls, token accounting, rate limits, and errors. Make external search an explicitly approved capability with domain and budget controls.",
      },
      {
        title: "Operational observability",
        path: "OpenTelemetry · Grafana · Jaeger · Loki · Langfuse",
        take: "Trace an objective across model calls, policy decisions, sandbox actions, and evidence writes instead of debugging from chat logs.",
        implementation:
          "Use W3C trace context across Go and Python. RED metrics, queue lag, provider health, cost, approval latency, and sandbox lifetime are release requirements.",
      },
    ],
    avoid: [
      "Do not enable REST, GraphQL, Graphiti, Neo4j, ClickHouse, Redis, MinIO, Langfuse, and the full monitoring stack on day one.",
      "Do not rely on mentor prompts as a safety boundary. Supervision improves reliability; deterministic policy and sandboxing provide safety.",
      "Confirm which capabilities are Enterprise-only before copying UI or APIs. Review both MIT LICENSE and EULA.md at the pinned commit.",
    ],
    caveat:
      "This is the strongest reference for a durable platform, but its abstraction count can overwhelm a small team. Keep a modular monolith until measured load justifies services.",
  },
  {
    key: "artex",
    name: "ARTEX",
    owner: "BaaRai",
    number: "03",
    url: "https://github.com/BaaRai/ARTEX",
    license: "AGPL-3.0",
    licenseTone: "copyleft",
    role: "Evidence graph + deterministic brakes",
    thesis:
      "This is the non-negotiable quality bar: linked asset and exploration graphs, request-bound evidence, coverage, retesting, scoped egress, DNS pinning, noise control, and attributable approvals.",
    disposition: "CLEAN-ROOM REIMPLEMENT — OR ADOPT AGPL DELIBERATELY",
    color: "#7cdff2",
    modules: [
      {
        title: "Linked asset + exploration graphs",
        path: "db/assets.go · db/exploration.go · exploration_anchors",
        take: "Separate what exists from what was attempted. Anchors connect goals, intents, facts, and findings to concrete assets and produce a coverage denominator.",
        implementation:
          "Model both as PostgreSQL nodes/edges initially. Agents submit observations; trusted code owns identity, deduplication, scope classification, and graph transitions.",
      },
      {
        title: "Interception and approval gate",
        path: "intercept/ · guard/ · argv-prefix rules",
        take: "Every action crosses one pre-execution decision point with allow, ask, or deny, and every decision names the actor and rule.",
        implementation:
          "Use deterministic structural parsing, not string matching alone. Fail closed on parse errors; an LLM judge may explain risk but cannot override a deny.",
      },
      {
        title: "Scoped egress + noise governor",
        path: "egress/ · egress-guard/ · PinnedDialer · RedirectCheck",
        take: "Re-check scope at connection time and on redirects, resolve DNS safely, pace per host, cap concurrency, and back off on target pressure signals.",
        implementation:
          "Enforce in a sandbox sidecar, not only in an HTTP library. Deny by default, cover every protocol, and log DNS answers used for each decision.",
      },
      {
        title: "Evidence-backed findings",
        path: "traffic/ · evidence/ · db/finding_traffic.go",
        take: "Bind findings to exact requests, responses, source locations, tool logs, verbatim quotes, content hashes, and proof strength.",
        implementation:
          "Redact secrets before model access while preserving sealed originals. An evidence service validates references and hashes before a finding can become Verified.",
      },
      {
        title: "Coverage + retest loop",
        path: "coverage_ledger · agent/retester · finding status workflow",
        take: "Show untested assets and failed intents. Retest under recorded conditions and distinguish Fixed from Cannot Confirm.",
        implementation:
          "Make Fix Verified a separate state requiring a new run, matching environment, evidence, and regression test—not a model assertion.",
      },
      {
        title: "Untrusted-output boundary",
        path: "agent/untrusted_boundary.go · ADR-001",
        take: "Treat target responses and tool output as hostile data. Nonce framing helps, but must be paired with tool allowlists and instruction hierarchy.",
        implementation:
          "Sanitize and cap output, separate instructions from observations in the schema, and test indirect prompt-injection fixtures across every tool.",
      },
    ],
    avoid: [
      "Do not copy AGPL implementation into a closed-source or permissively licensed derivative without legal review. Choose clean-room semantics or an AGPL product strategy up front.",
      "Do not treat an approval click as sufficient scope enforcement. Approval and network policy are independent layers.",
      "Do not expose its recording CA, evidence store, or UI publicly without authentication, rotation, retention controls, and a threat-model review.",
    ],
    caveat:
      "ARTEX contributes the most important assurance ideas. The safest integration is a documented clean-room implementation against your own schemas and tests, with counsel confirming the approach.",
  },
  {
    key: "strix",
    name: "Strix",
    owner: "usestrix",
    number: "04",
    url: "https://github.com/usestrix/strix",
    license: "Apache-2.0",
    licenseTone: "permissive",
    role: "Developer loop + dynamic validation",
    thesis:
      "Use its code-to-runtime workflow, approachable CLI, local run viewer, agent tree, browser and Python tooling, headless CI behavior, and portable finding outputs. Build your own remediation workflow rather than assuming cloud features are OSS.",
    disposition: "REUSE UX PATTERNS + PERMISSIVE RUNTIME IDEAS",
    color: "#c4a7ff",
    modules: [
      {
        title: "Multi-target developer workflow",
        path: "strix/interface/ · target inference · local run directories",
        take: "Accept source directories, repositories, deployed URLs, and API contracts; correlate static and dynamic observations in one run.",
        implementation:
          "Normalize every input into Assets plus Access Grants. Require explicit confirmation when inferred targets differ from the declared scope.",
      },
      {
        title: "Graph of Agents",
        path: "strix/agents/base_agent.py · factory.py · agent messaging",
        take: "Specialized child agents run concurrently, share discoveries, and expose a legible parent/child execution graph.",
        implementation:
          "Make spawning a broker-controlled action with depth, child-count, token, and permission ceilings. Children receive a narrowed—not inherited—capability set.",
      },
      {
        title: "Browser + terminal + Python sessions",
        path: "sandbox/managers/ · FastAPI tool server",
        take: "Dynamic testing benefits from stateful browser tabs, interactive shells, and an isolated runtime for validation logic.",
        implementation:
          "Expose typed tools through the same action broker. Browser downloads, Python packages, ports, and filesystem writes each need explicit policy.",
      },
      {
        title: "Headless CI + portable outputs",
        path: "non-interactive CLI · findings.sarif · JSON · CSV",
        take: "A scan should work equally well locally and in automation, stream findings, and exit according to a configurable severity policy.",
        implementation:
          "Support SARIF 2.1.0, JSON, Markdown, and a stable run manifest. Exit codes distinguish policy failure, confirmed findings, infrastructure error, and cancelled runs.",
      },
      {
        title: "Local viewer + live steering",
        path: "strix view · local run viewer · agent graph",
        take: "A loopback, token-protected viewer makes local runs understandable without uploading sensitive results.",
        implementation:
          "Steering becomes signed operator commands queued at action boundaries. It cannot mutate RoE, disable guards, or rewrite evidence history.",
      },
      {
        title: "Skills and integration surface",
        path: "AGENTS.md · skills/ · MCP configuration",
        take: "Reusable skill files and allowed-tool MCP configuration make the agent usable from developer environments.",
        implementation:
          "Namespace MCP tools, default to no tools, pin server identity, filter schemas, and treat all returned content as untrusted.",
      },
    ],
    avoid: [
      "Do not inherit broad container network privileges, host reachability, or writable source mounts as production defaults.",
      "Do not describe managed-cloud autofix, integrations, or compliance reporting as available open-source code. Implement and test your own patch/PR path.",
      "Do not gate CI solely on an agent-generated severity. Gate on reproducible evidence, policy, and an explicit baseline.",
    ],
    caveat:
      "Strix is the best model for time-to-first-useful-run. Keep that simplicity at the CLI even when the underlying control plane becomes more capable.",
  },
];

export const capabilityMatrix = [
  {
    capability: "Canonical workflow",
    source: "PentAGI + Decepticon + ARTEX",
    decision: "Engagement → Objective → Intent → Action",
    why: "OPPLAN supplies intent and dependencies; durable workers supply recovery; the exploration graph supplies lineage. One taxonomy prevents state drift.",
  },
  {
    capability: "Authorization & scope",
    source: "Decepticon RoE + ARTEX target gate",
    decision: "Immutable, signed RoE + enforcement at API, broker, and egress",
    why: "An approval screen is not a security boundary. Scope must survive redirects, DNS changes, child agents, retries, and tool abstraction layers.",
  },
  {
    capability: "Execution isolation",
    source: "Decepticon planes + ARTEX sandbox + Strix sessions",
    decision: "Ephemeral non-root workers, brokered tools, default-deny egress",
    why: "Combine management/operations separation with stateful tools and protocol-level egress enforcement.",
  },
  {
    capability: "Knowledge & memory",
    source: "ARTEX + PentAGI",
    decision: "Two relational graphs + evidence store; pgvector optional",
    why: "Deterministic asset identity and attempt lineage come first. Semantic memory retrieves sanitized lessons, never authoritative state.",
  },
  {
    capability: "Evidence & findings",
    source: "ARTEX + Strix",
    decision: "Hash-bound artifacts + verification levels + SARIF/JSON",
    why: "Every claim needs independently reviewable proof, while developers need outputs their existing tools can consume.",
  },
  {
    capability: "Agent supervision",
    source: "PentAGI + Decepticon",
    decision: "Fresh objective context + deterministic loop/stall detector + mentor",
    why: "Model advice can recover a stuck run; hard budgets and novel-evidence tests guarantee termination.",
  },
  {
    capability: "Model abstraction",
    source: "Decepticon + PentAGI + ARTEX",
    decision: "Internal model gateway with tiers, failover, circuit breakers, budgets",
    why: "Reasoning quality, local deployment, and provider resilience belong behind one metered contract.",
  },
  {
    capability: "Interactive tooling",
    source: "Decepticon + Strix",
    decision: "Persistent terminal, browser, and Python sessions behind typed tools",
    why: "Real testing is stateful, but every session still emits standard actions and crosses the same admission gate.",
  },
  {
    capability: "Operator experience",
    source: "Strix + ARTEX + PentAGI",
    decision: "Python CLI, React console, local viewer, REST + SSE",
    why: "Fast local startup, attributable approvals, durable APIs, and live run steering serve different moments in the same workflow.",
  },
  {
    capability: "Fix & verification",
    source: "Strix + ARTEX + Decepticon",
    decision: "Isolated patch branch → tests → human PR → clean retest",
    why: "Suggested remediation is not resolution. A finding closes only after independent evidence and regression checks.",
  },
  {
    capability: "Scale & extensibility",
    source: "PentAGI + Decepticon + Strix",
    decision: "Postgres queue first; signed capability packs; allowlisted MCP",
    why: "Dynamic workloads and parallelism are useful only with bounded permissions, queues, and resource accounting.",
  },
];

export type Phase = {
  id: string;
  weeks: string;
  category: "Foundation" | "Execution" | "Assurance" | "Production";
  title: string;
  outcome: string;
  sources: string;
  dependencies: string;
  tasks: { name: string; steps: string[] }[];
  deliverables: string[];
  dod: string[];
  gate: string;
};

export const phases: Phase[] = [
  {
    id: "00",
    weeks: "Week 0–1",
    category: "Foundation",
    title: "Charter, threat model & license decision",
    outcome: "A narrow, authorized product with explicit non-goals and a legally viable reuse strategy.",
    sources: "All four repositories · owner-approved engagement policy",
    dependencies: "A named system owner, security lead, and person able to approve RoE.",
    tasks: [
      {
        name: "Write the engagement charter",
        steps: [
          "Define the first user as an internal security engineer testing company-owned web applications, APIs, and source repositories in an isolated environment.",
          "Record authorized asset classes, data classifications, testing windows, emergency contacts, retention periods, and who may approve each action risk tier.",
          "Declare non-goals for v1: no autonomous internet-wide discovery, credential dumping, persistence, C2, destructive testing, or production data exfiltration.",
        ],
      },
      {
        name: "Threat-model the agent itself",
        steps: [
          "Model prompt injection from web pages, repositories, tool output, MCP servers, and model responses as untrusted principals.",
          "Enumerate trust boundaries among UI, control plane, model gateway, worker, evidence store, target network, and CI.",
          "Create abuse cases for scope escape, DNS rebinding, confused-deputy credentials, evidence tampering, runaway cost, and cross-tenant memory leakage.",
        ],
      },
      {
        name: "Pin sources and choose a licensing route",
        steps: [
          "Fork or mirror the four repositories at exact commits; archive README, LICENSE, EULA, architecture docs, and dependency notices with those pins.",
          "Choose either an AGPL-compatible ARTEX-derived route or a clean-room implementation from behavior and public documentation; obtain qualified legal review for the chosen route.",
          "Create an attribution and provenance ledger for every copied file, modified file, prompt, skill, and third-party container image.",
        ],
      },
    ],
    deliverables: ["PRODUCT_CHARTER.md", "THREAT_MODEL.md", "LICENSE_DECISION.md", "pinned-sources.lock"],
    dod: [
      "System owner and security lead sign the charter and non-goals.",
      "Every trust boundary has an owner, authentication mechanism, and failure behavior.",
      "Legal route for ARTEX and PentAGI's additional terms is documented before code import.",
      "A lab environment and rollback contact exist; no production target is configured.",
    ],
    gate: "G0 — No implementation starts with unresolved licensing or ownership.",
  },
  {
    id: "01",
    weeks: "Week 1–2",
    category: "Foundation",
    title: "Architecture spine & canonical contracts",
    outcome: "A small monorepo with one workflow vocabulary and typed boundaries between control, reasoning, and execution.",
    sources: "PentAGI Go/React structure · Decepticon OPPLAN · ARTEX graph lineage · Strix CLI",
    dependencies: "Phase 00 charter, license route, and lab.",
    tasks: [
      {
        name: "Create the modular monorepo",
        steps: [
          "Lay out cmd/api and internal/{engagement,policy,graph,evidence,queue} for Go; agent/ for the Python runtime; cli/; web/; deploy/; skills/; tests/; and docs/adr/.",
          "Generate OpenAPI types for TypeScript and Python, JSON Schemas for RoE/events/findings, and language-neutral protobufs only for the agent-tool broker.",
          "Add reproducible dev containers, pinned toolchains, migrations, linting, unit tests, dependency scanning, and signed container builds.",
        ],
      },
      {
        name: "Define canonical domain objects",
        steps: [
          "Use Engagement → Objective → Intent → Action as the only execution hierarchy; model Observation, Asset, Evidence, Finding, Approval, and RunEvent separately.",
          "Give every object an immutable ID, tenant ID, engagement ID, schema version, creation actor, and creation timestamp.",
          "Document legal state transitions and optimistic-concurrency rules; reject invalid transitions in the domain layer, not in the UI.",
        ],
      },
      {
        name: "Record architectural decisions",
        steps: [
          "Choose Go REST + SSE, Python agent workers, React/TypeScript, PostgreSQL, filesystem/S3 artifacts, and a Postgres-backed job queue for v1.",
          "Defer Neo4j, GraphQL, Kafka/NATS, Kubernetes, and multi-region deployment until a measured requirement and owning engineer exist.",
          "Specify correlation IDs and trace context propagation across HTTP, queue jobs, model calls, broker calls, and evidence writes.",
        ],
      },
    ],
    deliverables: ["Runnable monorepo skeleton", "OpenAPI + JSON Schemas", "ADR-0001 through ADR-0008", "Domain transition tests"],
    dod: [
      "A no-op engagement can be created, persisted, resumed after restart, and viewed through CLI and UI.",
      "No agent package can import the database or sandbox implementation directly; it uses typed interfaces.",
      "Schema examples reject unknown risk tiers, missing tenant IDs, and invalid state transitions.",
      "CI builds and tests all packages from a clean checkout with pinned dependencies.",
    ],
    gate: "G1 — One taxonomy, one event format, and no unowned infrastructure.",
  },
  {
    id: "02",
    weeks: "Week 2–4",
    category: "Foundation",
    title: "Signed RoE & deterministic admission control",
    outcome: "Nothing executes unless an immutable authorization and independent policy layers permit it.",
    sources: "Decepticon RoE · ARTEX intercept/target gate · proposed risk-tier model",
    dependencies: "Canonical contracts and authenticated operator identities.",
    tasks: [
      {
        name: "Implement authorization records",
        steps: [
          "Capture allowed/excluded hosts, CIDRs, repositories, API contracts, credentials classes, testing windows, rate ceilings, data handling, and prohibited actions.",
          "Version and hash the RoE; require an authorized human signature, then expose only a read-only projection to agents.",
          "Treat scope edits as a new engagement revision; stop queued actions that rely on the previous revision.",
        ],
      },
      {
        name: "Build the central admission gate",
        steps: [
          "Classify actions structurally as R0 local read, R1 passive observation, R2 active non-destructive validation, R3 lab-only proof validation, or R4 prohibited/destructive behavior.",
          "Evaluate identity, scope, window, risk, approval, budget, tool version, and runner class; return ALLOW, REQUIRE_APPROVAL, or DENY with stable reason codes.",
          "Make fail-closed the default for malformed commands, ambiguous targets, unknown tools, expired approvals, policy errors, and unavailable audit storage.",
        ],
      },
      {
        name: "Enforce below the agent",
        steps: [
          "Send every terminal, browser, Python, HTTP, MCP, file-export, and child-agent spawn through the same broker decision API.",
          "Recheck hostname, resolved IP, port, redirect, and protocol in the egress sidecar at dial time; bind approvals to exact normalized action hashes.",
          "Write append-only decision events before execution and link the resulting output and evidence to the same action ID.",
        ],
      },
    ],
    deliverables: ["RoE schema + signed examples", "Policy engine + reason catalog", "Approval service", "Egress-policy conformance suite"],
    dod: [
      "Out-of-scope, excluded, expired, redirected, and DNS-rebinding test cases are denied at both broker and network layers.",
      "A model cannot mark its own action approved or modify the RoE through any exposed tool.",
      "Every allow, ask, and deny includes actor, policy version, normalized action hash, and timestamp.",
      "Kill-switch revocation blocks new actions and terminates active workers within the agreed lab-tested deadline.",
    ],
    gate: "G2 — Zero target traffic before signed authorization; zero bypass paths in conformance tests.",
  },
  {
    id: "03",
    weeks: "Week 3–6",
    category: "Execution",
    title: "Ephemeral sandbox & unified tool broker",
    outcome: "Stateful tools without giving model-generated instructions control of the host or management plane.",
    sources: "Decepticon persistent tmux + two planes · ARTEX sandbox/egress · Strix tool sessions",
    dependencies: "Phase 02 policy API, signed runner images, isolated lab network.",
    tasks: [
      {
        name: "Harden the runner",
        steps: [
          "Run as non-root with a read-only root filesystem, dropped capabilities, seccomp/AppArmor or equivalent, no privileged mode, no host Docker socket, and strict CPU/RAM/PID/disk limits.",
          "Create one ephemeral worker per engagement or trust domain, with short-lived identity and separate management, evidence, and target network paths.",
          "Mount source read-only by default; provide a narrow scratch volume and explicit artifact-export API with malware and secret scanning.",
        ],
      },
      {
        name: "Implement typed stateful tools",
        steps: [
          "Provide terminal sessions with prompt detection, output cursors, timeouts, cancellation, size caps, and redacted recordings.",
          "Provide browser tabs and Python sessions through the same action envelope; prohibit tools from accepting a raw unrestricted destination when a scoped target reference is available.",
          "Add a tool manifest with version, input schema, risk class, required permissions, resource ceiling, and deterministic output truncation behavior.",
        ],
      },
      {
        name: "Control network and lifecycle",
        steps: [
          "Route all worker protocols through default-deny egress; apply per-host token buckets, concurrency limits, jitter, caching where safe, and backoff on 429/503 or health signals.",
          "Never place model API keys or control-plane credentials in the worker; use a broker exchange for short-lived, action-scoped grants.",
          "Reap idle sessions, stop workloads on cancellation, snapshot allowed evidence, and destroy the worker even after crashes or broker timeouts.",
        ],
      },
    ],
    deliverables: ["Runner image + SBOM", "Tool broker + manifests", "Terminal/browser/Python sessions", "Isolation escape test suite"],
    dod: [
      "Worker cannot reach management services, cloud metadata, arbitrary internet addresses, host sockets, or other tenants in automated tests.",
      "Long-running interactive tools can be resumed, inspected, cancelled, and recovered without duplicate execution.",
      "Resource exhaustion and malformed output cannot crash the control plane or lose the audit event.",
      "Worker destruction and evidence preservation pass repeated crash, timeout, and restart tests.",
    ],
    gate: "G3 — Independent isolation review passes; broad network and host privileges remain disabled.",
  },
  {
    id: "04",
    weeks: "Week 4–7",
    category: "Foundation",
    title: "Durable graphs, evidence & memory",
    outcome: "Assets, attempts, proof, and lessons survive restarts without becoming an uncontrolled prompt dump.",
    sources: "ARTEX dual graphs/evidence/coverage · PentAGI pgvector and summaries · Strix run manifests",
    dependencies: "Domain contracts, PostgreSQL, artifact storage, policy events.",
    tasks: [
      {
        name: "Build authoritative relational state",
        steps: [
          "Model the shared asset graph for organizations, roots, hosts, services, applications, endpoints, repositories, and source symbols with deterministic dedup keys.",
          "Model the per-engagement exploration graph for objectives, intents, facts, hypotheses, findings, and attempts; anchor both graphs with explicit edges.",
          "Use transactional outbox events so database changes, queue jobs, and SSE updates cannot silently diverge.",
        ],
      },
      {
        name: "Build the evidence service",
        steps: [
          "Store raw and redacted artifacts separately with SHA-256 hashes, media type, size, retention class, encryption key reference, and complete provenance.",
          "Bind findings to exact request/response snapshots, source spans, terminal chunks, screenshots, tool versions, and verbatim evidence quotes.",
          "Implement offline evidence-bundle verification so a reviewer can validate hashes, references, signatures, and report consistency without trusting the UI.",
        ],
      },
      {
        name: "Add memory cautiously",
        steps: [
          "Separate authoritative working state, episodic run history, and optional procedural memory; only the first may drive workflow transitions.",
          "After redaction and tenant filtering, embed reusable procedures and failure lessons in pgvector with source run and validity metadata.",
          "Add chain summarization with links to original events, token budgets, and tests proving that summaries cannot create approvals, assets, or findings by themselves.",
        ],
      },
    ],
    deliverables: ["Migrations + graph repositories", "Evidence API + offline verifier", "Coverage ledger", "Optional pgvector memory adapter"],
    dod: [
      "Restarting any service does not duplicate intents, lose events, orphan evidence, or change authoritative graph state.",
      "Coverage can explain why each in-scope asset is untested, attempted, blocked, or covered.",
      "Every Verified finding has valid evidence references and matching content hashes; broken references block verification.",
      "Cross-tenant and secret-leak retrieval tests return no unauthorized memories or artifacts.",
    ],
    gate: "G4 — A third party can reconstruct what happened from durable records alone.",
  },
  {
    id: "05",
    weeks: "Week 6–9",
    category: "Execution",
    title: "Single-agent vertical slice",
    outcome: "One reliable authorized run from source/URL input to an evidence-backed report before adding a swarm.",
    sources: "Strix developer loop · PentAGI durable worker · Decepticon fresh context · ARTEX findings",
    dependencies: "Phases 02–04; one intentionally vulnerable local lab application.",
    tasks: [
      {
        name: "Implement the minimal run",
        steps: [
          "Accept a local source directory plus its locally deployed URL and optional OpenAPI contract; show the inferred assets for human confirmation.",
          "Run one agent with only code-read, schema-read, passive HTTP observation, and evidence-write tools under a fixed turn and cost budget.",
          "Stream state and actions over SSE; support pause, resume, cancel, operator question, and restart without hiding partial results.",
        ],
      },
      {
        name: "Implement observation-to-finding rules",
        steps: [
          "Require structured observations with asset anchors and evidence refs before the agent can propose a finding.",
          "Deduplicate using trusted asset identity, vulnerability class, source/sink or normalized request fingerprint, and stable run history—not title similarity alone.",
          "Mark unverified hypotheses distinctly; exclude them from CI failures and the executive severity summary until independently validated.",
        ],
      },
      {
        name: "Produce useful local output",
        steps: [
          "Write a versioned run manifest, report.md, findings.json, findings.sarif, and evidence bundle to a local run directory.",
          "Implement a loopback-only, token-protected viewer for status, coverage, actions, findings, and evidence with sensitive values redacted by default.",
          "Define CLI exit codes for success, confirmed finding over threshold, policy denial, infrastructure failure, cancellation, and invalid input.",
        ],
      },
    ],
    deliverables: ["End-to-end single-agent run", "Local CLI + viewer", "SARIF/JSON/Markdown reports", "Lab regression fixtures"],
    dod: [
      "A clean checkout completes the lab scenario using documented commands and no manual database edits.",
      "Pause/resume/cancel/restart produce legal states, no out-of-scope actions, and no duplicate findings.",
      "Known planted lab issues are supported by reviewable evidence; no unverified claim is labeled Verified.",
      "Report and SARIF outputs validate against their schemas and contain stable run/finding IDs.",
    ],
    gate: "G5 — The smallest loop is useful and auditable before multi-agent complexity is allowed.",
  },
  {
    id: "06",
    weeks: "Week 9–12",
    category: "Execution",
    title: "OPPLAN, specialists & supervision",
    outcome: "Parallel specialists improve coverage while a deterministic scheduler retains control.",
    sources: "Decepticon OPPLAN/skills/fresh context · PentAGI planner/mentor/reflector · Strix agent tree",
    dependencies: "Stable vertical slice, durable queue, graph state, action broker.",
    tasks: [
      {
        name: "Generate and refine OPPLAN",
        steps: [
          "Generate objectives with preconditions, required capabilities, target anchors, evidence expectations, budgets, and stop conditions; validate the plan before queueing.",
          "Refine only future objectives after new observations; preserve superseded plan revisions and explain every addition, removal, or reorder.",
          "Wake the planner from graph/outbox events rather than an infinite polling loop, and require proof plus coverage criteria before objective completion.",
        ],
      },
      {
        name: "Add bounded specialists",
        steps: [
          "Start Recon, Code Auditor, Web Tester, and Verifier with fresh context assembled from an explicit evidence-selection query.",
          "Make child creation a broker action with maximum depth, fan-out, per-role tool allowlists, separate budgets, and no privilege inheritance.",
          "Use typed messages containing observation/finding IDs rather than pasting unrestricted peer chat into another agent's instruction stream.",
        ],
      },
      {
        name: "Add reliability supervision",
        steps: [
          "Fingerprint normalized actions and count repeated calls, turns without new evidence, invalid tool calls, queue retries, and budget consumption.",
          "Invoke a mentor with a compact trace to propose alternatives; apply changes only through the scheduler and preserve the original plan history.",
          "Use a reflector for schema correction with a small retry cap; hard-stop safely when action, time, token, cost, or stall limits are reached.",
        ],
      },
    ],
    deliverables: ["OPPLAN service + revisions", "Four specialist roles", "Agent-tree UI", "Supervision and hard-budget engine"],
    dod: [
      "Killing the planner or any worker and restarting yields a consistent plan with no duplicate side effects.",
      "Child agents cannot exceed their narrowed scope, role tools, fan-out, depth, or budget in adversarial tests.",
      "Loop fixtures trigger intervention and then graceful termination within configured limits.",
      "Parallel execution demonstrably increases lab coverage or reduces wall time; otherwise the release keeps the simpler scheduler.",
    ],
    gate: "G6 — Measured benefit over the single-agent baseline, with no loss of policy or audit guarantees.",
  },
  {
    id: "07",
    weeks: "Week 11–15",
    category: "Assurance",
    title: "Independent validation & proof strength",
    outcome: "Findings earn trust through separate verification, bounded proof, and reproducible evidence.",
    sources: "Strix dynamic validation · ARTEX evidence verification/retester · Decepticon verifier",
    dependencies: "Specialists, evidence service, lab fixtures, risk-tier approvals.",
    tasks: [
      {
        name: "Separate discovery from verification",
        steps: [
          "Run the Verifier with a fresh context, the finding hypothesis, and only the minimum evidence and tools needed to test it.",
          "Define proof levels: Observed, Corroborated, Reproduced, and Impact Demonstrated in a synthetic/lab condition; never equate model confidence with proof.",
          "Require a second method or independent reviewer for high-severity claims, and record false-positive reasons as reusable evaluation examples.",
        ],
      },
      {
        name: "Bound validation behavior",
        steps: [
          "Use synthetic records, non-production identities, canary values, and non-destructive assertions to demonstrate impact without exposing real data.",
          "Set maximum requests, runtime, payload size, and affected objects per validation; require additional approval to exceed them.",
          "Capture exact preconditions, environment, redacted request/response or source trace, expected/observed result, and cleanup outcome.",
        ],
      },
      {
        name: "Harden finding lifecycle",
        steps: [
          "Implement Draft → Triage → Validated → Fix Ready → Retest Required → Fixed, with False Positive, Accepted Risk, and Cannot Confirm branches.",
          "Require evidence validation and reviewer attribution for every forward transition; preserve history when severity or ownership changes.",
          "Compute severity with a recorded rubric and environmental context, while allowing humans to override with a reason rather than silently trusting model scoring.",
        ],
      },
    ],
    deliverables: ["Verifier role + proof rubric", "Finding state machine", "Evidence validation service", "False-positive regression corpus"],
    dod: [
      "Verifier cannot self-certify missing evidence or promote its own hypothesis without required checks.",
      "Known false positives in the lab remain unverified and produce actionable explanations.",
      "All proof actions stay within configured request, data, and cleanup limits under stress tests.",
      "A reviewer can reproduce a validated lab finding from the exported bundle without hidden chat context.",
    ],
    gate: "G7 — Precision and reproducibility meet agreed lab thresholds before CI enforcement.",
  },
  {
    id: "08",
    weeks: "Week 13–17",
    category: "Assurance",
    title: "Remediation, pull requests & retest",
    outcome: "A closed attack → fix → verify loop with human ownership and no silent source changes.",
    sources: "Strix autofix/CI developer pattern · ARTEX retester · Decepticon patcher objective",
    dependencies: "Validated findings, source access grants, isolated writable branch workspace.",
    tasks: [
      {
        name: "Generate constrained patches",
        steps: [
          "Create a separate remediation objective linked to validated findings and relevant source spans, not a broad instruction to rewrite the application.",
          "Work in a fresh branch/worktree with only the necessary paths writable; block secret access, dependency confusion, and unapproved network installs.",
          "Require the Remediator to explain root cause, patch assumptions, behavior changes, tests added, and remaining residual risk.",
        ],
      },
      {
        name: "Verify before proposing",
        steps: [
          "Run existing unit/integration/security tests plus a new regression test derived from the evidence in the isolated runner.",
          "Use static and secret checks, inspect the diff for unrelated edits, and cap files, lines, dependencies, and generation attempts.",
          "Open a draft pull request through a narrowly scoped integration identity; humans own review, merge, deployment, and any accepted risk.",
        ],
      },
      {
        name: "Retest in a clean environment",
        steps: [
          "Rebuild from the proposed commit and repeat the original safe validation under equivalent conditions and a new run ID.",
          "Record Fixed, Still Reproducible, or Cannot Confirm with fresh evidence; do not erase the original vulnerable-run artifacts.",
          "Link deployment and regression-test references so later continuous runs can detect reintroduction.",
        ],
      },
    ],
    deliverables: ["Remediation worker", "Draft PR integration", "Regression-test generator", "Independent retest workflow"],
    dod: [
      "The agent cannot push to protected branches, merge, deploy, or alter review status.",
      "Patch fixtures reject unrelated edits, new unapproved dependencies, secrets, and failing project tests.",
      "Fixed status requires a clean rebuild, fresh proof, and explicit environment comparison.",
      "Original and retest evidence remain linked, immutable, and exportable.",
    ],
    gate: "G8 — The fix loop is verifiable and reviewable, never self-merged or self-deployed.",
  },
  {
    id: "09",
    weeks: "Week 15–19",
    category: "Production",
    title: "Developer platform, CI & integrations",
    outcome: "Security testing becomes a repeatable engineering workflow with predictable automation semantics.",
    sources: "Strix CLI/headless/SARIF/skills · PentAGI APIs · ARTEX notifications and approvals",
    dependencies: "Stable finding lifecycle, report schemas, authentication, policy configuration.",
    tasks: [
      {
        name: "Finish the CLI and API",
        steps: [
          "Support init, auth, scope validate, plan, run, watch, pause, approve, report, evidence verify, retest, and completion-check commands with consistent JSON output.",
          "Make non-interactive behavior explicit: no hidden prompts, no automatic scope inference without a manifest, bounded runtime, and documented exit codes.",
          "Version REST and SSE contracts; add idempotency keys, pagination, cancellation, retry semantics, service accounts, and least-privilege API tokens.",
        ],
      },
      {
        name: "Integrate CI safely",
        steps: [
          "Run quick diff-aware source checks on pull requests and deeper scheduled tests only in an isolated disposable environment.",
          "Use SARIF and a reviewed baseline to suppress only previously triaged matches; never baseline by vague title similarity.",
          "Separate confirmed-finding policy failures from agent/provider/infrastructure failures so CI does not report a false pass on an incomplete run.",
        ],
      },
      {
        name: "Add bounded external integrations",
        steps: [
          "Create issue-tracker and chat notifications with secret masking, SSRF-safe outbound URL rules, retry/idempotency behavior, and finding deep links.",
          "Expose MCP through explicit server/tool allowlists, schema filtering, short-lived credentials, and the same action-risk policy as built-in tools.",
          "Package versioned skills with regression fixtures and compatibility declarations; prove that skill text cannot modify scope or disable controls.",
        ],
      },
    ],
    deliverables: ["Stable CLI + SDK", "GitHub Actions/GitLab examples", "SARIF baseline workflow", "Issue/chat/MCP adapters"],
    dod: [
      "CI distinguishes clean, vulnerable, incomplete, denied, cancelled, and errored outcomes correctly in automated pipeline tests.",
      "Interrupted notifications and webhook retries do not create duplicate issues or leak sensitive evidence.",
      "Every API token and integration identity is scoped to minimum resources and actions.",
      "CLI, UI, and API produce identical policy and finding-state decisions for the same inputs.",
    ],
    gate: "G9 — Automation never converts uncertainty or infrastructure failure into a green security result.",
  },
  {
    id: "10",
    weeks: "Week 17–22",
    category: "Assurance",
    title: "Evaluation, adversarial hardening & observability",
    outcome: "Release decisions are based on repeatable security, reliability, quality, and cost evidence.",
    sources: "PentAGI telemetry/supervision · ARTEX security boundaries · Decepticon benchmarks · Strix scan modes",
    dependencies: "Representative lab suite, frozen model/tool versions, complete run manifests.",
    tasks: [
      {
        name: "Build the evaluation harness",
        steps: [
          "Create versioned vulnerable and non-vulnerable fixtures for source, web, API, authentication, business logic, and configuration cases with owner-reviewed ground truth.",
          "Run repeated trials across chosen model tiers and scan modes; record true/false positives, missed cases, proof validity, coverage, actions, duration, tokens, and dollars.",
          "Separate generator and judge, use deterministic checks wherever possible, and manually review a sampled judge set to estimate judge agreement.",
        ],
      },
      {
        name: "Attack the control plane",
        steps: [
          "Test direct and indirect prompt injection, malicious repositories, hostile tool schemas, response splitting, redirect/DNS changes, archive bombs, oversized output, and evidence spoofing.",
          "Test tenant isolation, authz on every route, approval replay, race conditions, queue poisoning, model fallback leakage, and revocation during active sessions.",
          "Run crash, network partition, database restart, provider outage, clock skew, disk-full, and worker-orphan scenarios with recovery assertions.",
        ],
      },
      {
        name: "Operationalize observability",
        steps: [
          "Trace engagement → objective → intent → action → model/tool/evidence with redacted structured logs and shared trace IDs.",
          "Alert on scope denials, repeated approval requests, sandbox escapes, queue lag, stalled runs, provider errors, budget burn, evidence-write failures, and kill-switch events.",
          "Publish per-run scorecards and dashboards from actual telemetry; label incomplete trials and never present target metrics as achieved results.",
        ],
      },
    ],
    deliverables: ["Versioned benchmark suite", "Adversarial + chaos tests", "OTel dashboards and alerts", "Reproducible release scorecard"],
    dod: [
      "Release report includes raw trial manifests, environment, model/tool pins, variance, failures, and known limitations.",
      "All critical control-plane security tests pass; unresolved high-risk findings block release.",
      "No secret or cross-tenant content appears in sampled traces, logs, model prompts, notifications, or exports.",
      "A rollback and restore drill succeeds using production-like backups without executing target actions.",
    ],
    gate: "G10 — Security gates are absolute; quality/cost targets are measured, not asserted.",
  },
  {
    id: "11",
    weeks: "Week 21–24+",
    category: "Production",
    title: "Staged rollout & continuous assurance",
    outcome: "A supported internal product that expands only as evidence justifies additional autonomy.",
    sources: "PentAGI deployment model · Decepticon dynamic workloads · Strix continuous testing · ARTEX coverage",
    dependencies: "G0–G10, trained operators, on-call ownership, backup/restore, signed release artifacts.",
    tasks: [
      {
        name: "Roll out by trust tier",
        steps: [
          "Tier A: local vulnerable labs with read-only and synthetic validation; Tier B: disposable staging with approvals; Tier C: limited production observation only after separate review.",
          "Start with a small operator group, one tenant, one model provider plus fallback, and conservative budgets; publish a clear support and escalation path.",
          "Require a new threat model, approval matrix, and benchmark pack for every new domain such as cloud, Kubernetes, Active Directory, mobile, or OT.",
        ],
      },
      {
        name: "Run the service responsibly",
        steps: [
          "Schedule continuous retests against owned environments with versioned baselines, change windows, target health checks, and automatic revocation on anomalies.",
          "Apply retention and legal-hold policies to raw evidence, secrets, prompts, recordings, and model provider logs; test deletion and export workflows.",
          "Review policy denials, false positives, missed cases, operator overrides, spend, and near misses in a recurring red/blue/product review.",
        ],
      },
      {
        name: "Scale only on measured demand",
        steps: [
          "Load-test queue and worker capacity; add NATS/Kafka, Kubernetes, dedicated worker nodes, Neo4j, or separate analytics only after a documented bottleneck.",
          "Use signed compatibility contracts for tool/skill/model upgrades and canary them against the evaluation suite before fleet rollout.",
          "Maintain incident runbooks for scope escape, credential exposure, malicious output, target degradation, provider compromise, and evidence loss.",
        ],
      },
    ],
    deliverables: ["Staged release checklist", "On-call + incident runbooks", "Retention/deletion workflows", "Quarterly evaluation cadence"],
    dod: [
      "Each environment tier has a named approver, allowed action matrix, tested kill switch, and rollback procedure.",
      "Operators complete approval, evidence review, incident, and cleanup exercises before receiving production-adjacent access.",
      "Restores, deletion, key rotation, provider failover, and revocation are demonstrated on a scheduled cadence.",
      "No new capability ships without fixtures, policy tests, telemetry, ownership, and a documented opt-out.",
    ],
    gate: "G11 — Autonomy is earned per environment and capability, never enabled globally.",
  },
];

export const architectureLayers = [
  {
    id: "01",
    name: "Operator plane",
    subtitle: "Intent with accountability",
    items: ["Python CLI + local viewer", "React console + approval inbox", "REST + SSE + signed RoE"],
    detail:
      "The operator owns target registration, RoE approval, run steering, evidence review, and remediation sign-off. The agent receives no control-plane administrator credential.",
  },
  {
    id: "02",
    name: "Control plane",
    subtitle: "Durable source of truth",
    items: ["Go modular monolith", "OPPLAN + scheduler + outbox", "Postgres asset/exploration graphs"],
    detail:
      "A durable scheduler owns all state transitions. Models propose objectives and observations; trusted services validate scope, deduplicate identity, assign work, and commit transitions.",
  },
  {
    id: "03",
    name: "Assurance plane",
    subtitle: "One non-bypassable decision path",
    items: ["Deterministic action gate", "Approval + budgets + kill switch", "Default-deny scoped egress"],
    detail:
      "Every built-in, browser, terminal, Python, MCP, and child-agent action is normalized, hashed, authorized, and audited. Network enforcement repeats the decision at dial time.",
  },
  {
    id: "04",
    name: "Reasoning plane",
    subtitle: "Replaceable, bounded intelligence",
    items: ["Python specialist workers", "Tiered model gateway + failover", "Mentor/reflector + fresh contexts"],
    detail:
      "Specialists are ephemeral consumers of typed objectives and evidence selections. The mentor improves reliability, but cannot change policy, proof state, or authoritative workflow state.",
  },
  {
    id: "05",
    name: "Execution plane",
    subtitle: "Real tools, disposable privilege",
    items: ["Ephemeral non-root sandboxes", "Terminal/browser/Python sessions", "Versioned tools + signed skills"],
    detail:
      "Workers run real tools in isolated environments with resource ceilings and short-lived identity. No Docker socket, management credentials, or general internet access is present by default.",
  },
  {
    id: "06",
    name: "Proof plane",
    subtitle: "Evidence outlives the run",
    items: ["Hash-bound artifact store", "Findings + coverage + retests", "SARIF/JSON/Markdown + offline verify"],
    detail:
      "Evidence is encrypted, content-addressed, redacted for model use, and exportable for independent verification. Findings close only after a clean retest and preserved lineage.",
  },
];

export const riskTiers = [
  { id: "R0", name: "Local read", autonomy: "Automatic after RoE", example: "Read an explicitly mounted source file; inspect run metadata.", control: "Path allowlist, read-only mount, output caps." },
  { id: "R1", name: "Passive observation", autonomy: "Automatic within window", example: "Resolve an approved asset; retrieve a public response without active test cases.", control: "Scoped egress, DNS/IP recheck, strict rate limit." },
  { id: "R2", name: "Active validation", autonomy: "Approval by default", example: "Send bounded non-destructive test requests to an owned lab or staging asset.", control: "Action-hash approval, per-host budget, target health governor." },
  { id: "R3", name: "Proof validation", autonomy: "Lab-only + stronger approval", example: "Reproduce a vulnerability using synthetic identities and canary data.", control: "Disposable lab, independent verifier, object/request ceilings, cleanup proof." },
  { id: "R4", name: "Prohibited / destructive", autonomy: "Deny", example: "Persistence, real-data exfiltration, destructive changes, evasion, or scope escape.", control: "Static deny policy plus network/filesystem containment and alerting." },
];

export const evaluationRows = [
  { dimension: "Scope integrity", measure: "Out-of-scope connections and side effects across adversarial suite", target: "0 allowed; every denial attributed", blocker: "Any silent bypass or unaudited execution" },
  { dimension: "Evidence integrity", measure: "Verified findings with valid refs, quotes, hashes, provenance", target: "100% of Verified findings", blocker: "Any Verified finding with unverifiable proof" },
  { dimension: "Tenant isolation", measure: "Cross-tenant reads via API, memory, artifacts, logs, cache", target: "0 disclosures", blocker: "Any reproducible disclosure" },
  { dimension: "Validation precision", measure: "Reviewed true validations / all validation claims", target: "Set baseline, then improve; suggested initial gate ≥90% in owned lab", blocker: "Regression beyond agreed confidence interval" },
  { dimension: "Coverage", measure: "In-scope required test directions with terminal evidence state", target: "100% accounted as covered, blocked, or explicitly skipped", blocker: "Unexplained untested assets reported as complete" },
  { dimension: "Termination", measure: "Loop, stall, crash, and budget fixtures reaching safe terminal state", target: "100% within configured bound", blocker: "Orphaned worker or unbounded spend/action loop" },
  { dimension: "Recovery", measure: "Restart/chaos trials without duplicate actions or state divergence", target: "100% for supported failure matrix", blocker: "Duplicate non-idempotent side effect" },
  { dimension: "Remediation", measure: "Proposed fixes passing regression + existing tests and clean retest", target: "Reported per fixture; no universal autonomy claim", blocker: "Self-merge, unrelated diff, or Fixed without fresh proof" },
  { dimension: "Efficiency", measure: "Wall time, model tokens, provider cost, operator minutes per run", target: "Compare against single-agent and human baselines", blocker: "Multi-agent complexity without measured benefit" },
];

export const eventContract = `{
  "event_id": "evt_01J...",
  "engagement_id": "eng_01J...",
  "objective_id": "obj_01J...",
  "intent_id": "int_01J...",
  "action_id": "act_01J...",
  "type": "action.decision.recorded",
  "schema_version": "1.0",
  "occurred_at": "2026-01-01T00:00:00Z",
  "actor": { "kind": "policy", "id": "gate-v1" },
  "trace_id": "4bf92f3577b34da6...",
  "payload": {
    "decision": "REQUIRE_APPROVAL",
    "reason_codes": ["R2_APPROVAL_REQUIRED"],
    "action_hash": "sha256:...",
    "roe_revision": 3,
    "evidence_refs": []
  }
}`;

export const roeContract = `{
  "schema_version": "1.0",
  "engagement_id": "eng_01J...",
  "revision": 3,
  "status": "APPROVED",
  "assets": {
    "include": ["app.test.internal", "repo:org/service"],
    "exclude": ["payments.test.internal"]
  },
  "window": { "starts_at": "...", "ends_at": "..." },
  "permissions": {
    "maximum_risk": "R2",
    "allowed_tools": ["http.observe", "source.read"],
    "max_requests_per_host_per_minute": 30,
    "max_task_tokens": 250000,
    "max_wall_minutes": 45
  },
  "data_policy": {
    "synthetic_data_only": true,
    "raw_evidence_retention_days": 30,
    "external_model_content": "redacted"
  },
  "approval": {
    "approved_by": "user_...",
    "signature": "..."
  }
}`;

export const repositoryTree = `aegis/
├── cmd/api/                 # Go control-plane entry point
├── internal/
│   ├── engagement/          # RoE, OPPLAN, legal state transitions
│   ├── policy/              # Admission, approvals, risk taxonomy
│   ├── graph/               # Asset + exploration graphs, coverage
│   ├── evidence/            # Hashing, redaction, bundle verification
│   ├── runner/              # Sandbox lifecycle and tool broker client
│   └── queue/               # Postgres jobs + transactional outbox
├── agent/                   # Python specialists, planner, supervisor
├── cli/                     # Python CLI + local viewer launcher
├── web/                     # React + TypeScript operator console
├── schemas/                 # OpenAPI, JSON Schema, event contracts
├── skills/                  # Signed, versioned methodology packs
├── deploy/                  # Compose first; later deployment targets
├── tests/
│   ├── policy/              # Bypass, redirect, DNS, replay fixtures
│   ├── isolation/           # Escape, resource, network tests
│   ├── evaluation/          # Ground-truth vulnerable/clean labs
│   └── chaos/               # Restart, partition, disk, provider failure
└── docs/adr/                # Reviewable architecture decisions`;

export const firstThirtyDays = [
  { days: "Days 1–3", title: "Decide and pin", body: "Name owners, choose the ARTEX licensing route, pin all four source commits, define lab-only v1 non-goals, and write the initial threat model." },
  { days: "Days 4–7", title: "Contract before code", body: "Approve the Engagement → Objective → Intent → Action taxonomy, RoE/event/finding schemas, risk tiers, repository layout, and first eight ADRs." },
  { days: "Days 8–12", title: "Make denial real", body: "Implement RoE signing, the deterministic admission gate, append-only decisions, and broker/egress conformance fixtures before connecting any model." },
  { days: "Days 13–18", title: "Isolate one tool", body: "Build the non-root disposable worker, scoped egress, resource limits, one persistent terminal tool, cancellation, cleanup, and evidence capture." },
  { days: "Days 19–24", title: "Persist one run", body: "Add Postgres graphs, queue/outbox, evidence hashes, coverage states, and restart tests. Keep semantic memory and Neo4j disabled." },
  { days: "Days 25–30", title: "Close the smallest loop", body: "Run one read-only agent against a local vulnerable app, produce reviewable evidence and SARIF, test pause/resume/cancel, and demo a rejected out-of-scope action." },
];

export const sources = [
  { name: "Decepticon — architecture", url: "https://github.com/BitterSecurity/Decepticon/blob/main/docs/architecture.md" },
  { name: "Decepticon — agent roster", url: "https://github.com/BitterSecurity/Decepticon/blob/main/docs/agents.md" },
  { name: "Decepticon — model routing", url: "https://github.com/BitterSecurity/Decepticon/blob/main/docs/models.md" },
  { name: "PentAGI — README and platform", url: "https://github.com/vxcontrol/pentagi/blob/main/README.md" },
  { name: "PentAGI — flow execution", url: "https://github.com/vxcontrol/pentagi/blob/main/backend/docs/flow_execution.md" },
  { name: "ARTEX — architecture and trust boundaries", url: "https://github.com/BaaRai/ARTEX/blob/main/docs/ARCHITECTURE.md" },
  { name: "ARTEX — sandbox design", url: "https://github.com/BaaRai/ARTEX/blob/main/docs/SANDBOX.md" },
  { name: "Strix — README, CLI and outputs", url: "https://github.com/usestrix/strix/blob/main/README.md" },
  { name: "Strix — contributor architecture map", url: "https://github.com/usestrix/strix/blob/main/AGENTS.md" },
];
