import { ArrowDownRight, Check, FileCode2, Minus, ShieldCheck, X } from "lucide-react";
import { Reveal, SectionHeader, Tag } from "./Primitives";

const strategies = [
  { name: "Fork ARTEX as the base", verdict: "Conditional", body: "Fastest route to strong evidence and enforcement, but AGPL-3.0 shapes the product and you still need to replace orchestration, model, CLI, and runtime assumptions.", when: "Choose only if an AGPL product strategy and upstream architecture are deliberate fits." },
  { name: "Fork PentAGI as the base", verdict: "Viable", body: "A useful Go/React/durable-flow skeleton with permissive core licensing, but the ARTEX-grade evidence, egress, coverage, and admission semantics still become your responsibility.", when: "Choose after reviewing EULA.md and confirming the required features are actually OSS." },
  { name: "Compose all four side by side", verdict: "Reject", body: "Four policy models, four workflow taxonomies, multiple data stores, and inconsistent identities create exactly the seams an autonomous agent can accidentally cross.", when: "Do not choose this for one coherent agent product." },
  { name: "Clean core + extracted mechanisms", verdict: "Recommended", body: "Implement your canonical contracts and policy core, reuse Apache/MIT code selectively, clean-room the ARTEX behavior you need, and validate each imported mechanism against your own fixtures.", when: "Best long-term control; requires disciplined contracts and provenance from day one." },
];

const stack = [
  ["Control plane", "Go modular monolith", "Policy, workflow, queue, evidence, runner lifecycle, REST + SSE"],
  ["Agent runtime", "Python workers", "Fresh-context specialists behind a typed, policy-mediated broker"],
  ["Primary store", "PostgreSQL + JSONB", "Two relational graphs, workflow state, outbox, and initial job queue"],
  ["Semantic memory", "Optional pgvector", "Redacted procedural lessons only; never authoritative state"],
  ["Evidence", "Filesystem / S3-compatible", "Encrypted, content-hashed artifacts behind one evidence API"],
  ["Execution", "Docker first, disposable workers", "Non-root, no host socket, default-deny egress, strict resource ceilings"],
  ["Model access", "Internal gateway + LiteLLM pattern", "HIGH/MID/LOW tiers, budgets, redaction, failover, usage traces"],
  ["Experience", "Python CLI + React console", "Local viewer, headless CI, approval inbox, coverage and evidence review"],
];

const productCut = {
  include: [
    "Company-owned local vulnerable labs and disposable staging",
    "Source directory or repository + optional deployed URL + OpenAPI/Postman contract",
    "Read-only source review, passive observation, and explicitly approved bounded active validation",
    "Single-agent vertical slice, then four bounded specialists",
    "SARIF, JSON, Markdown, evidence bundle, draft patch branch, and clean retest",
  ],
  exclude: [
    "Arbitrary public targets or autonomous internet-wide discovery",
    "Production proof validation and any real-data exfiltration",
    "Persistence, C2, credential dumping, evasion, or destructive changes",
    "Self-approval, self-merge, self-deployment, or autonomous risk acceptance",
    "AD, cloud, mobile, OT/ICS, smart contracts, and other domain packs before separate gates",
  ],
};

export default function Decision() {
  return (
    <section id="decision" className="paper-section relative py-24 md:py-32">
      <div className="section-shell">
        <SectionHeader
          index="01"
          eyebrow="Executive architecture decision"
          title={<>One clean core.<br />Four donor philosophies.</>}
          body="The best system is not the union of every feature. It is the smallest coherent platform that combines Decepticon’s operation design, PentAGI’s durability, ARTEX’s assurance, and Strix’s developer loop without duplicating state or weakening scope."
          aside={
            <div className="border-l border-ink/20 pl-5">
              <ShieldCheck className="mb-4 h-5 w-5 text-[#587a2e]" />
              <p className="mono text-[10px] uppercase leading-5 tracking-[0.08em] text-ink/55">Default route: clean-room core, permissive reuse where appropriate, no autonomous production offense.</p>
            </div>
          }
        />

        <Reveal className="mt-16 grid border-l border-t border-ink/15 md:grid-cols-2" y={55}>
          {strategies.map((strategy, index) => (
            <div key={strategy.name} className={`relative border-b border-r border-ink/15 p-6 md:p-8 ${strategy.verdict === "Recommended" ? "bg-ink text-paper md:order-first" : ""}`}>
              <div className="flex items-center justify-between gap-3">
                <span className={`mono text-[9px] ${strategy.verdict === "Recommended" ? "text-paper/30" : "text-ink/30"}`}>OPTION / 0{index + 1}</span>
                <Tag dark={strategy.verdict === "Recommended"} className={strategy.verdict === "Reject" ? "border-[#a54c35]/35 text-[#9b4a32]" : strategy.verdict === "Recommended" ? "border-acid/35 text-acid" : ""}>{strategy.verdict}</Tag>
              </div>
              <h3 className="display mt-8 text-3xl tracking-[-0.04em]">{strategy.name}</h3>
              <p className={`mt-5 text-sm leading-6 ${strategy.verdict === "Recommended" ? "text-paper/55" : "text-ink/60"}`}>{strategy.body}</p>
              <div className={`mt-7 flex items-start gap-3 border-t pt-4 ${strategy.verdict === "Recommended" ? "border-paper/10" : "border-ink/10"}`}>
                {strategy.verdict === "Reject" ? <X className="mt-0.5 h-4 w-4 shrink-0 text-[#a54c35]" /> : strategy.verdict === "Recommended" ? <Check className="mt-0.5 h-4 w-4 shrink-0 text-acid" /> : <Minus className="mt-0.5 h-4 w-4 shrink-0 opacity-40" />}
                <p className={`text-xs leading-5 ${strategy.verdict === "Recommended" ? "text-paper/45" : "text-ink/50"}`}>{strategy.when}</p>
              </div>
            </div>
          ))}
        </Reveal>

        <div className="mt-24 grid gap-10 lg:grid-cols-12">
          <Reveal className="lg:col-span-4" y={45}>
            <FileCode2 className="mb-5 h-6 w-6 text-[#587a2e]" />
            <h3 className="display text-4xl leading-[1.02] tracking-[-0.045em]">The initial stack is a risk decision.</h3>
            <p className="mt-5 text-sm leading-6 text-ink/55">Fewer moving parts mean fewer unaudited trust boundaries. Keep logical planes separate in code, but deploy only what the first vertical slice needs.</p>
            <div className="mt-7 border-l border-ink/20 pl-5">
              <span className="mono text-[9px] uppercase tracking-[0.1em] text-[#587a2e]">Explicitly deferred</span>
              <p className="mt-3 text-xs leading-5 text-ink/50">Neo4j · GraphQL · Kafka/NATS · Kubernetes · ClickHouse · multi-region · autonomous domain packs</p>
            </div>
          </Reveal>
          <Reveal className="border-l border-t border-ink/15 lg:col-span-8" y={45} delay={0.08}>
            {stack.map(([concern, choice, reason], index) => (
              <div key={concern} className="grid gap-2 border-b border-r border-ink/15 p-5 md:grid-cols-[1fr_1.3fr_1.8fr] md:items-center md:gap-5">
                <div className="flex items-center gap-3"><span className="mono text-[8px] text-ink/25">0{index + 1}</span><span className="mono text-[9px] uppercase tracking-[0.07em] text-ink/45">{concern}</span></div>
                <span className="display text-lg font-medium tracking-[-0.02em]">{choice}</span>
                <span className="text-xs leading-5 text-ink/50">{reason}</span>
              </div>
            ))}
          </Reveal>
        </div>

        <Reveal className="mt-24 bg-[#e7e6dc] p-6 md:p-10" y={50}>
          <div className="grid gap-8 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <ArrowDownRight className="mb-5 h-6 w-6 text-[#587a2e]" />
              <span className="mono text-[10px] uppercase tracking-[0.12em] text-[#587a2e]">Product cut / v1</span>
              <h3 className="display mt-4 text-4xl leading-[1.02] tracking-[-0.045em]">Earn autonomy<br />in a narrow lane.</h3>
              <p className="mt-5 text-sm leading-6 text-ink/55">The first success criterion is not “it hacks everything.” It is “a reviewer can understand, constrain, reproduce, and close one owned-security loop.”</p>
            </div>
            <div className="grid gap-8 md:grid-cols-2 lg:col-span-8">
              <div>
                <div className="mono flex items-center gap-2 border-b border-ink/15 pb-3 text-[9px] uppercase tracking-[0.1em] text-[#587a2e]"><Check className="h-3.5 w-3.5" /> In the first release</div>
                <div className="mt-4 space-y-4">{productCut.include.map((item) => <p key={item} className="border-b border-ink/10 pb-4 text-xs leading-5 text-ink/60">{item}</p>)}</div>
              </div>
              <div>
                <div className="mono flex items-center gap-2 border-b border-ink/15 pb-3 text-[9px] uppercase tracking-[0.1em] text-[#9b4a32]"><X className="h-3.5 w-3.5" /> Hard non-goals</div>
                <div className="mt-4 space-y-4">{productCut.exclude.map((item) => <p key={item} className="border-b border-ink/10 pb-4 text-xs leading-5 text-ink/60">{item}</p>)}</div>
              </div>
            </div>
          </div>
        </Reveal>

        <Reveal className="mt-8 flex flex-col justify-between gap-4 border border-ink/15 p-5 text-xs leading-5 text-ink/50 md:flex-row md:items-center" y={20}>
          <p className="max-w-4xl"><span className="mono mr-2 text-[9px] uppercase tracking-[0.08em] text-ink">Research boundary:</span>Reviewed public repository documentation and license files on the main branches. This dossier is an architecture snapshot, not a security audit of the upstream projects. Pin exact commits, verify current terms, and test every assumption in your own lab.</p>
          <Tag>Not legal advice</Tag>
        </Reveal>
      </div>
    </section>
  );
}
