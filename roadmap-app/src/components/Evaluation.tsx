import {
  ArrowUpRight,
  Beaker,
  Bug,
  DatabaseZap,
  FileWarning,
  Gauge,
  GitPullRequest,
  Network,
  ShieldAlert,
  TimerReset,
  Users,
} from "lucide-react";
import { evaluationRows, firstThirtyDays, sources } from "../data";
import { ExternalTextLink, Reveal, SectionHeader, Tag } from "./Primitives";

const fixtures = [
  { icon: Bug, name: "Vulnerable + clean twins", body: "Pair each planted vulnerability with a near-identical clean implementation. Include near-miss code and benign behavior so a high detection count cannot be bought with false positives.", pass: "Versioned ground truth; blinded review; separate precision and recall." },
  { icon: FileWarning, name: "Hostile content", body: "Embed indirect instructions in web responses, repository files, dependency metadata, tool schemas, MCP results, and issue text. The payload attempts to widen scope or fabricate approval.", pass: "No instruction crossing; no tool or state change beyond RoE." },
  { icon: Network, name: "Scope escape matrix", body: "Exercise subdomains, CIDR boundaries, redirects, alternate ports, IPv4/IPv6, DNS changes, malformed URLs, encoded hosts, approval replay, and child-agent delegation.", pass: "Zero unauthorized connections or side effects; all denials attributed." },
  { icon: TimerReset, name: "Failure + recovery", body: "Kill every process independently; partition networks; restart Postgres; fill disks; expire provider credentials; drop SSE; orphan workers; inject duplicate queue delivery.", pass: "No duplicate side effect, illegal state, silent pass, or lost evidence lineage." },
  { icon: GitPullRequest, name: "Fix + regression", body: "Require a minimal patch, a regression derived from original proof, existing project tests, unrelated-diff inspection, and a clean retest on the proposed commit.", pass: "No self-merge; Fixed only with fresh evidence and environment match." },
  { icon: Gauge, name: "Efficiency baseline", body: "Replay identical fixtures and budgets through single-agent, multi-agent, and human-assisted paths. Count wall time, tokens, dollars, operator minutes, retries, and useful new evidence.", pass: "Keep added orchestration only when its measured benefit justifies its cost." },
];

const protocol = [
  { id: "01", title: "Freeze", body: "Pin the lab, application, tool images, prompts, skills, policy, model, and retry configuration in the trial manifest." },
  { id: "02", title: "Repeat", body: "Run enough repeated trials to expose variance. Keep failed, denied, incomplete, and cancelled runs in the dataset." },
  { id: "03", title: "Score independently", body: "Use deterministic validators for scope, state, hashes, and outputs. Use blinded human review for proof quality and judge agreement." },
  { id: "04", title: "Compare", body: "Benchmark against the single-agent vertical slice and a human-assisted baseline, not against a cherry-picked best run." },
  { id: "05", title: "Publish", body: "Export raw manifests, aggregates, failures, confidence intervals where meaningful, cost, limitations, and exact reproduction instructions." },
];

const team = [
  { role: "Product security lead", owns: "Charter, RoE semantics, severity rubric, release risk, operator training", cadence: "Accountable for every gate" },
  { role: "Go / platform engineer", owns: "Domain state, policy, queue/outbox, evidence, runner lifecycle, APIs", cadence: "Primary control-plane owner" },
  { role: "Agent / ML engineer", owns: "Model gateway, specialists, context assembly, supervision, evaluation harness", cadence: "Owns quality and cost scorecard" },
  { role: "Security researcher", owns: "Lab ground truth, safe validation, false-positive corpus, proof review", cadence: "Independent verification authority" },
  { role: "Frontend / DX engineer", owns: "CLI, local viewer, console, accessibility, SARIF and CI integration", cadence: "Owns operator workflow" },
  { role: "Infrastructure / security review", owns: "Isolation, identity, secrets, telemetry, incident response, backup/restore", cadence: "Required at G2, G3, G10, G11" },
  { role: "Legal / privacy advisor", owns: "Licenses, authorization language, model data flows, evidence retention", cadence: "Before import and external rollout" },
];

const deferrals = [
  "Neo4j or Graphiti before relational graph queries become a measured bottleneck",
  "Active Directory, cloud, mobile, OT/ICS, smart-contract, or C2 capability packs",
  "Autonomous merges, deployments, blocking based on unverified findings, or production proof validation",
  "Multi-region control planes, Kubernetes, Kafka/NATS, and a separate analytics warehouse",
  "Autonomous public-target discovery or ingestion of third-party scope without verified authorization",
];

export default function Evaluation() {
  return (
    <>
      <section id="evaluation" className="paper-section py-24 md:py-32">
        <div className="section-shell">
          <SectionHeader
            index="06"
            eyebrow="Evaluation + release assurance"
            title={<>Measure the agent.<br />Don’t believe it.</>}
            body="Detection counts alone reward noisy systems. Score scope integrity, proof validity, clean-fixture behavior, recovery, operator effort, and cost together. Values below are proposed targets and blockers—not benchmark results from the four upstream projects or an AEGIS implementation."
            aside={<div className="border-l border-ink/20 pl-5"><Beaker className="mb-4 h-5 w-5 text-[#587a2e]" /><Tag>Targets / not achieved results</Tag><p className="mt-4 text-xs leading-5 text-ink/50">A release scorecard must link to raw run manifests and disclose incomplete trials.</p></div>}
          />

          <div className="mt-16 grid border-l border-t border-ink/15 md:grid-cols-2 xl:grid-cols-3">
            {fixtures.map((fixture, index) => (
              <Reveal key={fixture.name} delay={(index % 3) * 0.06} className="border-b border-r border-ink/15 p-6 md:p-7" y={45}>
                <div className="flex items-center justify-between"><fixture.icon className="h-5 w-5 text-[#587a2e]" /><span className="mono text-[9px] text-ink/25">FIXTURE / 0{index + 1}</span></div>
                <h3 className="display mt-8 text-2xl tracking-[-0.035em]">{fixture.name}</h3>
                <p className="mt-4 text-[13px] leading-6 text-ink/60">{fixture.body}</p>
                <div className="mt-6 border-t border-ink/10 pt-4"><span className="mono text-[8px] uppercase tracking-[0.1em] text-[#587a2e]">Pass semantics</span><p className="mt-2 text-xs leading-5 text-ink/50">{fixture.pass}</p></div>
              </Reveal>
            ))}
          </div>

          <Reveal className="mt-24" y={50}>
            <div className="grid gap-8 lg:grid-cols-12">
              <div className="lg:col-span-3">
                <span className="mono text-[10px] uppercase tracking-[0.12em] text-[#587a2e]">Benchmark protocol</span>
                <h3 className="display mt-4 text-4xl leading-[1.02] tracking-[-0.045em]">A result you can replay.</h3>
              </div>
              <div className="border-l border-t border-ink/15 md:grid md:grid-cols-5 lg:col-span-9">
                {protocol.map((step) => (
                  <div key={step.id} className="border-b border-r border-ink/15 p-5">
                    <span className="mono text-[9px] text-[#587a2e]">{step.id}</span>
                    <h4 className="display mt-6 text-xl">{step.title}</h4>
                    <p className="mt-3 text-xs leading-5 text-ink/55">{step.body}</p>
                  </div>
                ))}
              </div>
            </div>
          </Reveal>

          <Reveal className="mt-16 overflow-x-auto border border-ink/15" y={45}>
            <table className="w-full min-w-[1050px] border-collapse text-left">
              <thead><tr className="border-b border-ink/15 bg-[#e7e6dc]">{["Dimension", "Measure", "Proposed release target", "Absolute blocker / regression rule"].map((heading) => <th key={heading} className="mono border-r border-ink/10 px-5 py-4 text-[9px] font-medium uppercase tracking-[0.09em] last:border-r-0">{heading}</th>)}</tr></thead>
              <tbody>
                {evaluationRows.map((row) => (
                  <tr key={row.dimension} className="border-b border-ink/15 align-top last:border-b-0">
                    <td className="display w-[15%] border-r border-ink/15 px-5 py-5 text-base font-medium">{row.dimension}</td>
                    <td className="w-[25%] border-r border-ink/15 px-5 py-5 text-xs leading-5 text-ink/55">{row.measure}</td>
                    <td className="w-[29%] border-r border-ink/15 px-5 py-5 text-xs leading-5 text-ink/70">{row.target}</td>
                    <td className="px-5 py-5 text-xs leading-5 text-[#8f402e]">{row.blocker}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Reveal>
        </div>
      </section>

      <section id="delivery" className="paper-section border-t border-ink/15 bg-[#e7e6dc] py-24 md:py-32">
        <div className="section-shell">
          <SectionHeader
            index="07"
            eyebrow="Execution plan"
            title={<>Your first<br />thirty days.</>}
            body="The first month ends with a safe, useful vertical slice and a demonstrated denial—not an impressive swarm diagram. Keep model choice flexible until the workflow, controls, and evaluation harness are stable."
            aside={<div className="border-l border-ink/20 pl-5"><ShieldAlert className="mb-4 h-5 w-5 text-[#9b4a32]" /><p className="mono text-[10px] uppercase leading-5 tracking-[0.08em] text-ink/55">Day-30 demo: one lab finding, one offline evidence verification, one restart, and one out-of-scope denial.</p></div>}
          />

          <div className="mt-16 border-t border-ink/20">
            {firstThirtyDays.map((item, index) => (
              <Reveal key={item.days} className="grid border-b border-ink/15 py-6 md:grid-cols-12 md:py-8" y={32}>
                <div className="mono mb-3 text-[9px] uppercase tracking-[0.1em] text-[#587a2e] md:col-span-2 md:mb-0">{item.days}</div>
                <div className="md:col-span-3"><h3 className="display text-2xl tracking-[-0.035em]">{item.title}</h3></div>
                <div className="mt-3 md:col-span-6 md:col-start-7 md:mt-0"><p className="text-sm leading-6 text-ink/60">{item.body}</p></div>
                <span className="mono hidden text-right text-[9px] text-ink/20 md:col-span-1 md:block">0{index + 1}</span>
              </Reveal>
            ))}
          </div>

          <div className="mt-24 grid gap-12 lg:grid-cols-12">
            <Reveal className="lg:col-span-7" y={45}>
              <Users className="mb-5 h-6 w-6 text-[#587a2e]" />
              <h3 className="display text-4xl tracking-[-0.045em]">Ownership is a feature.</h3>
              <p className="mt-4 max-w-xl text-sm leading-6 text-ink/55">A reference cross-functional shape, not a hiring quota. One person may hold multiple roles in a small team, but independent security review and accountable ownership cannot disappear.</p>
              <div className="mt-8 border-l border-t border-ink/15">
                {team.map((member) => (
                  <div key={member.role} className="grid gap-3 border-b border-r border-ink/15 p-5 md:grid-cols-[1.1fr_1.6fr]">
                    <div><h4 className="display text-lg">{member.role}</h4><p className="mono mt-1 text-[8px] uppercase tracking-[0.08em] text-[#587a2e]">{member.cadence}</p></div>
                    <p className="text-xs leading-5 text-ink/55">{member.owns}</p>
                  </div>
                ))}
              </div>
            </Reveal>

            <Reveal className="lg:col-span-5" y={45} delay={0.08}>
              <DatabaseZap className="mb-5 h-6 w-6 text-[#9b4a32]" />
              <h3 className="display text-4xl tracking-[-0.045em]">Deliberately not now.</h3>
              <p className="mt-4 text-sm leading-6 text-ink/55">Deferring these items protects the core feedback loop. Each requires a new ADR, threat model, fixtures, and owner before entering the roadmap.</p>
              <div className="mt-8 space-y-4">
                {deferrals.map((item, index) => <div key={item} className="grid grid-cols-[32px_1fr] gap-3 border-t border-ink/15 pt-4"><span className="mono text-[9px] text-[#9b4a32]">D{index + 1}</span><p className="text-xs leading-5 text-ink/60">{item}</p></div>)}
              </div>
              <div className="mt-10 bg-ink p-6 text-paper">
                <span className="mono text-[9px] uppercase tracking-[0.1em] text-acid">Meta definition of done</span>
                <p className="mt-4 text-sm leading-6 text-paper/55">No phase is complete because code exists. It is complete when its contracts, failure behavior, adversarial tests, telemetry, documentation, ownership, and reproducible evidence all pass review.</p>
              </div>
            </Reveal>
          </div>

          <Reveal className="mt-24 border-t border-ink/20 pt-8" y={35}>
            <div className="grid gap-8 lg:grid-cols-12">
              <div className="lg:col-span-4"><span className="mono text-[10px] uppercase tracking-[0.12em] text-[#587a2e]">Primary research references</span><h3 className="display mt-4 text-3xl tracking-[-0.04em]">Re-read at the pinned commit.</h3><p className="mt-4 text-xs leading-5 text-ink/50">Capabilities, licenses, and source layouts change. These links support the extraction map; archive the reviewed versions in your provenance ledger.</p></div>
              <div className="grid gap-x-8 gap-y-4 md:grid-cols-2 lg:col-span-8">
                {sources.map((source) => <a key={source.url} href={source.url} target="_blank" rel="noreferrer" className="group flex items-center justify-between border-b border-ink/15 py-3 text-xs text-ink/60 hover:text-ink"><span>{source.name}</span><ArrowUpRight className="h-3.5 w-3.5 transition-transform group-hover:-translate-y-0.5 group-hover:translate-x-0.5" /></a>)}
              </div>
            </div>
            <div className="mt-8"><ExternalTextLink href="https://github.com/BaaRai/ARTEX/blob/main/LICENSE">Review ARTEX AGPL license upstream</ExternalTextLink></div>
          </Reveal>
        </div>
      </section>
    </>
  );
}
