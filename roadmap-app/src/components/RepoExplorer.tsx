import { useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import { ArrowUpRight, Ban, Check, FileCode2, Scale, TriangleAlert } from "lucide-react";
import { capabilityMatrix, repos, type RepoKey } from "../data";
import { cn } from "../utils/cn";
import { Reveal, SectionHeader, Tag } from "./Primitives";

export default function RepoExplorer() {
  const [active, setActive] = useState<RepoKey>("artex");
  const reduced = useReducedMotion();
  const repo = repos.find((item) => item.key === active)!;

  return (
    <section id="sources" className="paper-section relative py-24 md:py-32">
      <div className="section-shell">
        <SectionHeader
          index="02"
          eyebrow="Source extraction map"
          title={<>Take the mechanisms.<br />Leave the gravity.</>}
          body="Do not merge four repositories and hope their abstractions cooperate. Pin each source, extract the mechanism behind a typed boundary, and keep one canonical state model. Select a repository for its exact contribution and failure modes."
          aside={
            <div className="border-l border-ink/20 pl-5">
              <Scale className="mb-4 h-5 w-5 text-[#587a2e]" />
              <p className="mono text-[10px] uppercase leading-5 tracking-[0.08em] text-ink/55">
                License decision precedes code import. ARTEX is AGPL-3.0; PentAGI includes a separate EULA.
              </p>
            </div>
          }
        />

        <Reveal className="mt-16" y={55}>
          <div className="grid border-l border-t border-ink/15 md:grid-cols-2 xl:grid-cols-4" role="tablist" aria-label="Repository dossiers">
            {repos.map((item) => {
              const selected = item.key === active;
              return (
                <button
                  key={item.key}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  aria-controls="repo-dossier"
                  onClick={() => setActive(item.key)}
                  className={cn(
                    "group relative min-h-[210px] overflow-hidden border-b border-r border-ink/15 p-5 text-left transition-colors duration-300 md:p-6",
                    selected ? "bg-ink text-paper" : "bg-transparent text-ink hover:bg-ink/[0.045]",
                  )}
                >
                  <div className="flex items-start justify-between">
                    <span className={cn("mono text-[10px]", selected ? "text-paper/40" : "text-ink/35")}>/{item.number}</span>
                    <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: item.color }} />
                  </div>
                  <h3 className="display mt-8 text-3xl font-medium tracking-[-0.045em]">{item.name}</h3>
                  <p className={cn("mt-2 text-xs leading-5", selected ? "text-paper/50" : "text-ink/50")}>{item.role}</p>
                  <div className={cn("mono mt-6 text-[8px] uppercase tracking-[0.1em]", selected ? "text-paper/40" : "text-ink/40")}>
                    {item.owner} · {item.license}
                  </div>
                  {selected && (
                    <motion.div
                      layoutId={reduced ? undefined : "repo-active-line"}
                      className="absolute inset-x-0 bottom-0 h-1"
                      style={{ backgroundColor: item.color }}
                    />
                  )}
                </button>
              );
            })}
          </div>
        </Reveal>

        <div id="repo-dossier" role="tabpanel" className="border-x border-b border-ink/15">
          <AnimatePresence mode="wait" initial={false}>
            <motion.div
              key={repo.key}
              initial={reduced ? false : { opacity: 0, y: 18 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduced ? undefined : { opacity: 0, y: -10 }}
              transition={{ duration: 0.35, ease: [0.2, 0.75, 0.25, 1] }}
            >
              <div className="grid lg:grid-cols-12">
                <div className="border-b border-ink/15 p-6 md:p-9 lg:col-span-8 lg:border-b-0 lg:border-r">
                  <div className="flex flex-wrap items-center gap-3">
                    <Tag>{repo.disposition}</Tag>
                    <Tag className={repo.licenseTone === "copyleft" ? "border-[#b4442f]/40 text-[#963b29]" : ""}>{repo.license}</Tag>
                  </div>
                  <p className="display mt-6 max-w-4xl text-xl leading-[1.45] tracking-[-0.025em] md:text-2xl">{repo.thesis}</p>
                  <a
                    href={repo.url}
                    target="_blank"
                    rel="noreferrer"
                    className="link-line mono mt-6 inline-flex items-center gap-2 text-[10px] uppercase tracking-[0.1em] text-ink/60 hover:text-ink"
                  >
                    Inspect pinned source upstream <ArrowUpRight className="h-3.5 w-3.5" />
                  </a>
                </div>
                <div className="p-6 md:p-9 lg:col-span-4">
                  <div className="flex items-center gap-3 text-[#9b4a32]">
                    <TriangleAlert className="h-4 w-4 shrink-0" />
                    <span className="mono text-[9px] uppercase tracking-[0.12em]">Integration caveat</span>
                  </div>
                  <p className="mt-4 text-sm leading-6 text-ink/60">{repo.caveat}</p>
                </div>
              </div>

              <div className="border-t border-ink/15">
                {repo.modules.map((module, index) => (
                  <div key={module.title} className="grid border-b border-ink/15 last:border-b-0 md:grid-cols-12">
                    <div className="p-5 md:col-span-3 md:border-r md:border-ink/15 md:p-7">
                      <div className="flex items-start gap-4">
                        <span className="mono mt-1 text-[9px] text-ink/30">{String(index + 1).padStart(2, "0")}</span>
                        <div>
                          <h4 className="display text-lg font-medium tracking-[-0.025em]">{module.title}</h4>
                          <div className="mono mt-3 flex items-start gap-2 text-[9px] leading-5 text-ink/40">
                            <FileCode2 className="mt-0.5 h-3 w-3 shrink-0" />
                            <span>{module.path}</span>
                          </div>
                        </div>
                      </div>
                    </div>
                    <div className="px-5 pb-5 md:col-span-4 md:border-r md:border-ink/15 md:p-7">
                      <div className="mono mb-3 flex items-center gap-2 text-[8px] uppercase tracking-[0.12em] text-[#587a2e]">
                        <Check className="h-3 w-3" /> Extract this
                      </div>
                      <p className="text-[13px] leading-6 text-ink/65">{module.take}</p>
                    </div>
                    <div className="px-5 pb-6 md:col-span-5 md:p-7">
                      <div className="mono mb-3 text-[8px] uppercase tracking-[0.12em] text-ink/40">AEGIS implementation</div>
                      <p className="text-[13px] leading-6 text-ink/65">{module.implementation}</p>
                    </div>
                  </div>
                ))}
              </div>

              <div className="grid border-t border-ink/15 bg-[#e8e6dd] lg:grid-cols-12">
                <div className="p-6 md:p-8 lg:col-span-3 lg:border-r lg:border-ink/15">
                  <Ban className="mb-4 h-5 w-5 text-[#a54c35]" />
                  <h4 className="display text-xl font-medium">Do not inherit</h4>
                </div>
                <div className="grid gap-5 p-6 md:p-8 lg:col-span-9">
                  {repo.avoid.map((item, index) => (
                    <div key={item} className="grid grid-cols-[28px_1fr] gap-3">
                      <span className="mono text-[9px] text-ink/30">X{index + 1}</span>
                      <p className="text-[13px] leading-6 text-ink/65">{item}</p>
                    </div>
                  ))}
                </div>
              </div>
            </motion.div>
          </AnimatePresence>
        </div>

        <Reveal className="mt-24" y={50}>
          <div className="mb-8 flex flex-col justify-between gap-5 md:flex-row md:items-end">
            <div>
              <span className="mono text-[10px] uppercase tracking-[0.14em] text-[#587a2e]">Decision record / capability collisions</span>
              <h3 className="display mt-4 text-4xl font-medium tracking-[-0.045em] md:text-5xl">When two sources overlap,<br />this is the tie-breaker.</h3>
            </div>
            <p className="max-w-md text-sm leading-6 text-ink/55">The source column names inspiration, not runtime dependency. The decision column is the architecture to implement.</p>
          </div>
          <div className="overflow-x-auto border border-ink/15">
            <table className="w-full min-w-[1060px] border-collapse text-left">
              <thead>
                <tr className="border-b border-ink/20 bg-ink text-paper">
                  {["Capability", "Source inspiration", "AEGIS decision", "Why this wins"].map((heading) => (
                    <th key={heading} className="mono border-r border-paper/10 px-5 py-4 text-[9px] font-medium uppercase tracking-[0.12em] last:border-r-0">{heading}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {capabilityMatrix.map((row, index) => (
                  <tr key={row.capability} className="border-b border-ink/15 align-top last:border-b-0 hover:bg-ink/[0.025]">
                    <td className="w-[16%] border-r border-ink/15 px-5 py-5">
                      <span className="mono mr-3 text-[8px] text-ink/30">{String(index + 1).padStart(2, "0")}</span>
                      <span className="display text-base font-medium">{row.capability}</span>
                    </td>
                    <td className="w-[19%] border-r border-ink/15 px-5 py-5 text-xs leading-5 text-ink/55">{row.source}</td>
                    <td className="w-[27%] border-r border-ink/15 px-5 py-5 text-[13px] font-medium leading-5">{row.decision}</td>
                    <td className="px-5 py-5 text-[13px] leading-6 text-ink/55">{row.why}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
