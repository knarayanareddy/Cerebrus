import { useMemo, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "framer-motion";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  Circle,
  Download,
  Flag,
  Layers3,
  RotateCcw,
} from "lucide-react";
import { phases } from "../data";
import { cn } from "../utils/cn";
import type { ChecklistState } from "../utils/brief";
import { Reveal, SectionHeader, Tag } from "./Primitives";

const categories = ["All", "Foundation", "Execution", "Assurance", "Production"] as const;

type Props = {
  checklist: ChecklistState;
  onToggle: (key: string) => void;
  onReset: () => void;
  onExport: () => void;
};

export default function Roadmap({ checklist, onToggle, onReset, onExport }: Props) {
  const [activeId, setActiveId] = useState("00");
  const [category, setCategory] = useState<(typeof categories)[number]>("All");
  const [openTasks, setOpenTasks] = useState<number[]>([0]);
  const [confirmReset, setConfirmReset] = useState(false);
  const reduced = useReducedMotion();
  const filtered = category === "All" ? phases : phases.filter((phase) => phase.category === category);
  const active = phases.find((phase) => phase.id === activeId) ?? phases[0];
  const totalChecks = useMemo(() => phases.reduce((sum, phase) => sum + phase.dod.length, 0), []);
  const completedChecks = Object.values(checklist).filter(Boolean).length;
  const activeIndex = phases.findIndex((phase) => phase.id === active.id);

  const selectPhase = (id: string) => {
    setActiveId(id);
    setOpenTasks([0]);
    if (window.innerWidth < 1024) {
      window.setTimeout(() => document.getElementById("phase-detail")?.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" }), 50);
    }
  };

  const changeCategory = (next: (typeof categories)[number]) => {
    setCategory(next);
    const first = next === "All" ? phases[0] : phases.find((phase) => phase.category === next);
    if (first && next !== "All" && active.category !== next) selectPhase(first.id);
  };

  const toggleTask = (index: number) => {
    setOpenTasks((current) => current.includes(index) ? current.filter((item) => item !== index) : [...current, index]);
  };

  const phaseDone = active.dod.filter((_, index) => checklist[`${active.id}-${index}`]).length;

  return (
    <section id="roadmap" className="paper-section py-24 md:py-32">
      <div className="section-shell">
        <SectionHeader
          index="04"
          eyebrow="Implementation roadmap"
          title={<>Twelve phases.<br />No gate theater.</>}
          body="An indicative 24-week path for a small senior team, with overlapping work only where dependencies allow. Checking an item records your own implementation progress in this browser—it does not assert that AEGIS has been built or tested."
          aside={
            <div>
              <div className="flex items-end justify-between">
                <span className="mono text-[9px] uppercase tracking-[0.1em] text-ink/45">Your local checklist</span>
                <span className="display text-3xl">{completedChecks}<span className="text-base text-ink/30">/{totalChecks}</span></span>
              </div>
              <div className="mt-3 h-1.5 bg-ink/10">
                <motion.div className="h-full origin-left bg-[#6f953a]" animate={{ scaleX: totalChecks ? completedChecks / totalChecks : 0 }} style={{ width: "100%" }} />
              </div>
              <button type="button" onClick={onExport} className="btn-light mt-5 w-full !min-h-[42px] !px-3">
                <Download className="h-3.5 w-3.5" /> Export brief + checklist
              </button>
            </div>
          }
        />

        <Reveal className="mt-14 flex flex-col gap-3 border-y border-ink/15 py-4 md:flex-row md:items-center md:justify-between" y={25}>
          <div className="flex flex-wrap gap-2" aria-label="Filter phases by category">
            {categories.map((item) => (
              <button
                type="button"
                key={item}
                onClick={() => changeCategory(item)}
                className={cn(
                  "mono border px-3 py-2 text-[9px] uppercase tracking-[0.08em] transition-colors",
                  category === item ? "border-ink bg-ink text-paper" : "border-ink/15 text-ink/50 hover:border-ink/45",
                )}
              >
                {item} <span className="ml-1 opacity-45">{item === "All" ? phases.length : phases.filter((phase) => phase.category === item).length}</span>
              </button>
            ))}
          </div>
          <div className="relative flex items-center gap-3">
            <span className="mono text-[9px] text-ink/35">Saved locally on change</span>
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="mono inline-flex items-center gap-2 text-[9px] uppercase tracking-[0.08em] text-ink/45 hover:text-ink"
            >
              <RotateCcw className="h-3 w-3" /> Reset
            </button>
            <AnimatePresence>
              {confirmReset && (
                <motion.div
                  initial={{ opacity: 0, y: 8, scale: 0.97 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={{ opacity: 0, y: 5, scale: 0.98 }}
                  className="absolute right-0 top-9 z-20 w-72 border border-ink/20 bg-paper p-4 shadow-xl"
                >
                  <p className="text-xs leading-5 text-ink/65">Clear all {completedChecks} checked definition-of-done items? This only changes your local checklist.</p>
                  <div className="mt-4 flex gap-2">
                    <button type="button" onClick={() => { onReset(); setConfirmReset(false); }} className="mono bg-ink px-3 py-2 text-[9px] uppercase text-paper">Clear checks</button>
                    <button type="button" onClick={() => setConfirmReset(false)} className="mono border border-ink/20 px-3 py-2 text-[9px] uppercase">Cancel</button>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        </Reveal>

        <div className="mt-8 grid items-start gap-6 lg:grid-cols-12">
          <Reveal className="lg:col-span-4" y={45}>
            <div className="border-l border-t border-ink/15">
              <AnimatePresence mode="popLayout" initial={false}>
                {filtered.map((phase) => {
                  const selected = phase.id === active.id;
                  const count = phase.dod.filter((_, index) => checklist[`${phase.id}-${index}`]).length;
                  return (
                    <motion.button
                      layout={!reduced}
                      initial={reduced ? false : { opacity: 0, x: -15 }}
                      animate={{ opacity: 1, x: 0 }}
                      exit={reduced ? undefined : { opacity: 0, x: 10 }}
                      transition={{ duration: 0.25 }}
                      type="button"
                      key={phase.id}
                      onClick={() => selectPhase(phase.id)}
                      className={cn(
                        "relative grid w-full grid-cols-[42px_1fr_auto] gap-3 border-b border-r border-ink/15 p-4 text-left transition-colors md:p-5",
                        selected ? "bg-ink text-paper" : "hover:bg-ink/[0.04]",
                      )}
                    >
                      <span className={cn("mono pt-1 text-[10px]", selected ? "text-acid" : "text-ink/35")}>{phase.id}</span>
                      <span>
                        <span className="display block text-[17px] font-medium leading-5 tracking-[-0.02em]">{phase.title}</span>
                        <span className={cn("mono mt-2 block text-[8px] uppercase tracking-[0.08em]", selected ? "text-paper/40" : "text-ink/40")}>{phase.weeks} · {phase.category}</span>
                      </span>
                      <span className={cn("mono pt-1 text-[8px]", count === phase.dod.length ? "text-[#628635]" : selected ? "text-paper/35" : "text-ink/30")}>
                        {count === phase.dod.length ? <Check className="h-4 w-4" /> : `${count}/${phase.dod.length}`}
                      </span>
                    </motion.button>
                  );
                })}
              </AnimatePresence>
            </div>
            <div className="border-b border-r border-ink/15 bg-[#e7e6dc] p-5">
              <Layers3 className="mb-3 h-4 w-4 text-[#587a2e]" />
              <p className="text-xs leading-5 text-ink/55">Phases 02–04 deliberately overlap: policy, isolation, and evidence are designed together and tested as one trust boundary.</p>
            </div>
          </Reveal>

          <div id="phase-detail" className="scroll-mt-24 lg:col-span-8">
            <AnimatePresence mode="wait" initial={false}>
              <motion.article
                key={active.id}
                initial={reduced ? false : { opacity: 0, y: 25 }}
                animate={{ opacity: 1, y: 0 }}
                exit={reduced ? undefined : { opacity: 0, y: -14 }}
                transition={{ duration: 0.4, ease: [0.2, 0.75, 0.25, 1] }}
                className="border border-ink/15"
              >
                <header className="bg-ink p-6 text-paper md:p-9">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex gap-2"><Tag dark>Phase {active.id}</Tag><Tag dark>{active.weeks}</Tag></div>
                    <span className="mono text-[9px] text-paper/40">{phaseDone}/{active.dod.length} DoD checks</span>
                  </div>
                  <h3 className="display mt-7 max-w-3xl text-4xl font-medium leading-[1.02] tracking-[-0.045em] md:text-5xl">{active.title}</h3>
                  <p className="mt-5 max-w-3xl text-sm leading-6 text-paper/55">{active.outcome}</p>
                  <div className="mt-7 grid gap-5 border-t border-paper/10 pt-5 md:grid-cols-2">
                    <div><span className="mono text-[8px] uppercase tracking-[0.1em] text-acid/70">Source inputs</span><p className="mt-2 text-xs leading-5 text-paper/45">{active.sources}</p></div>
                    <div><span className="mono text-[8px] uppercase tracking-[0.1em] text-acid/70">Dependencies</span><p className="mt-2 text-xs leading-5 text-paper/45">{active.dependencies}</p></div>
                  </div>
                </header>

                <div className="flex items-center justify-between border-b border-ink/15 px-5 py-4 md:px-8">
                  <span className="mono text-[9px] uppercase tracking-[0.1em] text-ink/45">Work packages / sub-steps</span>
                  <button
                    type="button"
                    onClick={() => setOpenTasks(openTasks.length === active.tasks.length ? [] : active.tasks.map((_, index) => index))}
                    className="mono text-[9px] uppercase tracking-[0.08em] text-ink/50 hover:text-ink"
                  >
                    {openTasks.length === active.tasks.length ? "Collapse all" : "Expand all"}
                  </button>
                </div>

                <div>
                  {active.tasks.map((task, index) => {
                    const open = openTasks.includes(index);
                    return (
                      <div key={task.name} className="border-b border-ink/15">
                        <button type="button" onClick={() => toggleTask(index)} className="flex w-full items-center gap-4 px-5 py-5 text-left hover:bg-ink/[0.025] md:px-8" aria-expanded={open}>
                          <span className="mono text-[9px] text-[#587a2e]">{active.id}.{index + 1}</span>
                          <span className="display flex-1 text-lg font-medium tracking-[-0.02em]">{task.name}</span>
                          <motion.span animate={{ rotate: open ? 180 : 0 }}><ChevronDown className="h-4 w-4 text-ink/40" /></motion.span>
                        </button>
                        <AnimatePresence initial={false}>
                          {open && (
                            <motion.div
                              initial={reduced ? false : { height: 0, opacity: 0 }}
                              animate={{ height: "auto", opacity: 1 }}
                              exit={reduced ? undefined : { height: 0, opacity: 0 }}
                              transition={{ duration: 0.3 }}
                              className="overflow-hidden"
                            >
                              <ol className="mx-5 mb-6 border-l border-ink/15 md:mx-8">
                                {task.steps.map((step, stepIndex) => (
                                  <li key={step} className="relative grid grid-cols-[34px_1fr] gap-2 pb-5 pl-5 last:pb-1">
                                    <span className="absolute -left-[3px] top-2 h-1.5 w-1.5 rounded-full bg-[#6f953a]" />
                                    <span className="mono pt-0.5 text-[9px] text-ink/30">{String(stepIndex + 1).padStart(2, "0")}</span>
                                    <p className="text-[13px] leading-6 text-ink/65">{step}</p>
                                  </li>
                                ))}
                              </ol>
                            </motion.div>
                          )}
                        </AnimatePresence>
                      </div>
                    );
                  })}
                </div>

                <div className="grid md:grid-cols-2">
                  <div className="border-b border-ink/15 p-5 md:border-b-0 md:border-r md:p-8">
                    <span className="mono text-[9px] uppercase tracking-[0.1em] text-ink/40">Required deliverables</span>
                    <div className="mt-5 space-y-3">
                      {active.deliverables.map((item) => (
                        <div key={item} className="flex items-start gap-3"><Circle className="mt-1 h-3 w-3 fill-ink/10 text-ink/30" /><span className="mono text-[10px] leading-5 text-ink/65">{item}</span></div>
                      ))}
                    </div>
                  </div>
                  <div className="p-5 md:p-8">
                    <div className="flex items-center justify-between">
                      <span className="mono text-[9px] uppercase tracking-[0.1em] text-ink/40">Definition of done</span>
                      <span className="mono text-[8px] text-ink/30">Click to track</span>
                    </div>
                    <div className="mt-4 space-y-2">
                      {active.dod.map((item, index) => {
                        const key = `${active.id}-${index}`;
                        const checked = Boolean(checklist[key]);
                        return (
                          <label key={key} className={cn("flex cursor-pointer items-start gap-3 border p-3 transition-colors", checked ? "border-[#6f953a]/35 bg-[#6f953a]/[0.07]" : "border-ink/10 hover:border-ink/25")}>
                            <input type="checkbox" className="sr-only" checked={checked} onChange={() => onToggle(key)} />
                            <span className={cn("mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center border", checked ? "border-[#6f953a] bg-[#6f953a] text-paper" : "border-ink/25")}>
                              {checked && <Check className="h-3 w-3" />}
                            </span>
                            <span className={cn("text-xs leading-5", checked ? "text-ink/45 line-through decoration-ink/20" : "text-ink/65")}>{item}</span>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                </div>

                <div className="flex items-start gap-4 border-t border-ink/15 bg-[#e7e6dc] p-5 md:p-7">
                  <Flag className="mt-0.5 h-4 w-4 shrink-0 text-[#587a2e]" />
                  <div><span className="mono text-[8px] uppercase tracking-[0.1em] text-ink/40">Mandatory exit gate</span><p className="display mt-2 text-lg leading-6 tracking-[-0.02em]">{active.gate}</p></div>
                </div>
              </motion.article>
            </AnimatePresence>

            <div className="mt-4 flex items-center justify-between">
              <button type="button" disabled={activeIndex === 0} onClick={() => selectPhase(phases[Math.max(0, activeIndex - 1)].id)} className="btn-light !min-h-[42px] disabled:cursor-not-allowed disabled:opacity-25"><ArrowLeft className="h-3.5 w-3.5" /> Previous</button>
              <span className="mono text-[9px] text-ink/30">PHASE {active.id} / 11</span>
              <button type="button" disabled={activeIndex === phases.length - 1} onClick={() => selectPhase(phases[Math.min(phases.length - 1, activeIndex + 1)].id)} className="btn-light !min-h-[42px] disabled:cursor-not-allowed disabled:opacity-25">Next <ArrowRight className="h-3.5 w-3.5" /></button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
