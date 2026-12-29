import { useRef, useState } from "react";
import {
  AnimatePresence,
  motion,
  useMotionValueEvent,
  useReducedMotion,
  useScroll,
  useTransform,
  type MotionValue,
} from "framer-motion";
import {
  BadgeCheck,
  Database,
  FileKey2,
  GitPullRequest,
  ScanSearch,
  ShieldCheck,
  SquareTerminal,
  Workflow,
} from "lucide-react";
import { architectureLayers, repos } from "../data";
import { cn } from "../utils/cn";
import { Reveal, SectionHeader, Tag } from "./Primitives";

const pipeline = [
  { name: "Authorize", sub: "Signed RoE", icon: FileKey2, source: "DECEPTICON + ARTEX" },
  { name: "Plan", sub: "Durable OPPLAN", icon: Workflow, source: "DECEPTICON + PENTAGI" },
  { name: "Execute", sub: "Bounded tools", icon: SquareTerminal, source: "DECEPTICON + STRIX" },
  { name: "Observe", sub: "Graph + evidence", icon: Database, source: "ARTEX + PENTAGI" },
  { name: "Verify", sub: "Independent proof", icon: BadgeCheck, source: "ARTEX + STRIX" },
  { name: "Fix + retest", sub: "Human-owned PR", icon: GitPullRequest, source: "STRIX + ARTEX" },
];

function ConvergingCard({ progress, index }: { progress: MotionValue<number>; index: number }) {
  const repo = repos[index];
  const destinations = [
    { x: 190, y: 126 },
    { x: -190, y: 126 },
    { x: 190, y: -126 },
    { x: -190, y: -126 },
  ];
  const x = useTransform(progress, [0.12, 0.5], [0, destinations[index].x]);
  const y = useTransform(progress, [0.12, 0.5], [0, destinations[index].y]);
  const scale = useTransform(progress, [0.12, 0.5, 0.62], [1, 0.54, 0.3]);
  const opacity = useTransform(progress, [0.38, 0.58], [1, 0]);
  const positions = ["left-0 top-0", "right-0 top-0", "bottom-0 left-0", "bottom-0 right-0"];
  return (
    <motion.div
      className={cn("absolute h-[190px] w-[310px] border border-paper/15 bg-[#151812] p-5", positions[index])}
      style={{ x, y, scale, opacity }}
    >
      <div className="flex items-center justify-between">
        <span className="mono text-[9px] text-paper/35">SOURCE / {repo.number}</span>
        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: repo.color }} />
      </div>
      <h3 className="display mt-7 text-3xl tracking-[-0.045em]">{repo.name}</h3>
      <p className="mt-2 text-xs text-paper/45">{repo.role}</p>
      <div className="mono absolute bottom-5 left-5 right-5 border-t border-paper/10 pt-3 text-[8px] uppercase tracking-[0.08em] text-paper/30">{repo.disposition}</div>
    </motion.div>
  );
}

function StaticLoop() {
  return (
    <div className="section-shell py-24">
      <SectionHeader
        index="03"
        eyebrow="Architecture convergence"
        title={<>Four systems.<br />One enforceable loop.</>}
        body="Models propose; trusted services decide. Every source contributes to one stateful loop, not another independent agent hierarchy."
        dark
      />
      <div className="mt-14 grid gap-3 md:grid-cols-2">
        {pipeline.map((step, index) => (
          <div key={step.name} className="dark-card relative p-5">
            <div className="flex items-center gap-4">
              <span className="flex h-10 w-10 items-center justify-center border border-acid/25 text-acid"><step.icon className="h-4 w-4" /></span>
              <div>
                <h3 className="display text-xl">{index + 1}. {step.name}</h3>
                <p className="mono mt-1 text-[8px] uppercase tracking-[0.1em] text-paper/40">{step.sub} · {step.source}</p>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function ScrollScene() {
  const ref = useRef<HTMLDivElement>(null);
  const reduced = useReducedMotion();
  const { scrollYProgress } = useScroll({ target: ref, offset: ["start start", "end end"] });
  const [stage, setStage] = useState(0);
  useMotionValueEvent(scrollYProgress, "change", (value) => {
    const next = value < 0.34 ? 0 : value < 0.7 ? 1 : 2;
    if (next !== stage) setStage(next);
  });
  const coreScale = useTransform(scrollYProgress, [0.18, 0.46, 0.68, 0.86], [0.45, 1, 1.1, 0.68]);
  const coreOpacity = useTransform(scrollYProgress, [0.16, 0.35, 0.7, 0.86], [0, 1, 1, 0]);
  const coreRotate = useTransform(scrollYProgress, [0.2, 0.72], [-25, 0]);
  const pathLength = useTransform(scrollYProgress, [0.22, 0.52], [0, 1]);
  const pipelineOpacity = useTransform(scrollYProgress, [0.65, 0.79], [0, 1]);
  const pipelineScale = useTransform(scrollYProgress, [0.64, 0.82], [0.82, 1]);
  const pipelineClip = useTransform(scrollYProgress, [0.65, 0.84], ["inset(0% 50% 0% 50%)", "inset(0% 0% 0% 0%)"]);
  const titleOpacity = useTransform(scrollYProgress, [0, 0.18, 0.82, 0.98], [1, 0.4, 0.4, 1]);
  const progressScale = useTransform(scrollYProgress, [0, 1], [0, 1]);

  if (reduced) return <div className="hidden lg:block"><StaticLoop /></div>;

  const stageCopy = [
    { number: "01", title: "Extract the strongest primitive", body: "Four sources remain references behind boundaries—not four runtimes competing for state." },
    { number: "02", title: "Converge on one trusted core", body: "The policy gate and evidence model are shared by every agent, tool, protocol, and report." },
    { number: "03", title: "Close the defensive loop", body: "A finding is not the finish. The system carries proof into a human-owned fix and a clean retest." },
  ];

  return (
    <div ref={ref} className="relative hidden h-[300vh] lg:block">
      <div className="grid-dark sticky top-0 h-screen overflow-hidden bg-ink">
        <div className="hero-vignette pointer-events-none absolute inset-0 opacity-70" />
        <motion.div className="absolute left-6 top-0 h-full w-px origin-top bg-acid/60" style={{ scaleY: progressScale }} />
        <div className="section-shell relative flex h-full flex-col pb-10 pt-24">
          <motion.div className="grid grid-cols-12 gap-6" style={{ opacity: titleOpacity }}>
            <div className="col-span-3">
              <div className="mono flex items-center gap-3 text-[9px] uppercase tracking-[0.13em] text-paper/45">
                <span className="text-acid">03</span><span className="h-px w-8 bg-paper/25" />Architecture convergence
              </div>
            </div>
            <div className="col-span-6">
              <h2 className="display text-[clamp(3rem,5vw,5.6rem)] leading-[0.92] tracking-[-0.055em]">Four systems.<br /><span className="text-acid">One enforceable loop.</span></h2>
            </div>
            <div className="col-span-3 pt-2">
              <AnimatePresence mode="wait">
                <motion.div
                  key={stage}
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -8 }}
                  transition={{ duration: 0.3 }}
                >
                  <span className="mono text-[10px] text-acid">STATE / {stageCopy[stage].number}</span>
                  <h3 className="display mt-3 text-lg">{stageCopy[stage].title}</h3>
                  <p className="mt-3 text-xs leading-5 text-paper/45">{stageCopy[stage].body}</p>
                </motion.div>
              </AnimatePresence>
            </div>
          </motion.div>

          <div className="relative mt-4 flex flex-1 items-center justify-center">
            <div className="relative h-[440px] w-[860px]">
              {[0, 1, 2, 3].map((index) => <ConvergingCard key={index} progress={scrollYProgress} index={index} />)}
              <svg className="pointer-events-none absolute inset-0 h-full w-full" viewBox="0 0 860 440">
                {[["120", "95"], ["740", "95"], ["120", "345"], ["740", "345"]].map(([x, y], index) => (
                  <motion.line
                    key={index}
                    x1={x}
                    y1={y}
                    x2="430"
                    y2="220"
                    stroke={repos[index].color}
                    strokeOpacity=".5"
                    strokeWidth="1"
                    style={{ pathLength }}
                  />
                ))}
              </svg>
              <motion.div
                className="absolute left-1/2 top-1/2 flex h-48 w-48 items-center justify-center rounded-full border border-acid/40 bg-ink shadow-[0_0_90px_rgba(201,246,111,0.12)]"
                style={{ x: "-50%", y: "-50%", scale: coreScale, opacity: coreOpacity, rotate: coreRotate }}
              >
                <div className="absolute inset-3 rounded-full border border-dashed border-acid/20" />
                <div className="text-center">
                  <ShieldCheck className="mx-auto mb-3 h-7 w-7 text-acid" />
                  <div className="display text-2xl tracking-[-0.04em]">AEGIS CORE</div>
                  <div className="mono mt-2 text-[8px] uppercase tracking-[0.13em] text-paper/45">Policy + evidence</div>
                </div>
              </motion.div>
            </div>

            <motion.div
              className="absolute inset-x-0 top-1/2"
              style={{ y: "-50%", opacity: pipelineOpacity, scale: pipelineScale, clipPath: pipelineClip }}
            >
              <div className="grid grid-cols-6 border-l border-t border-paper/15 bg-ink/95">
                {pipeline.map((step, index) => (
                  <div key={step.name} className="relative min-h-[210px] border-b border-r border-paper/15 p-5">
                    <div className="flex items-center justify-between">
                      <step.icon className="h-5 w-5 text-acid" />
                      <span className="mono text-[9px] text-paper/25">0{index + 1}</span>
                    </div>
                    <h3 className="display mt-9 text-2xl tracking-[-0.035em]">{step.name}</h3>
                    <p className="mt-2 text-xs text-paper/45">{step.sub}</p>
                    <div className="mono absolute bottom-5 left-5 right-5 text-[7px] leading-4 tracking-[0.08em] text-paper/30">{step.source}</div>
                    {index < pipeline.length - 1 && <div className="absolute -right-1.5 top-1/2 z-10 h-3 w-3 rotate-45 border-r border-t border-acid/50 bg-ink" />}
                  </div>
                ))}
              </div>
              <div className="mono mt-4 flex justify-between text-[8px] uppercase tracking-[0.12em] text-paper/35">
                <span>Human authorization enters</span><span>Every transition emits durable evidence</span><span>Verified defense exits</span>
              </div>
            </motion.div>
          </div>

          <div className="flex items-center justify-between border-t border-paper/10 pt-4">
            <span className="mono text-[8px] uppercase tracking-[0.12em] text-paper/30">Scroll to transform the system</span>
            <div className="flex gap-2">
              {[0, 1, 2].map((item) => <span key={item} className={cn("h-1 w-12 transition-colors", stage >= item ? "bg-acid" : "bg-paper/15")} />)}
            </div>
            <span className="mono text-[8px] text-paper/30">REAL SCROLL POSITION / 0—1</span>
          </div>
        </div>
      </div>
    </div>
  );
}

export default function ArchitectureScene() {
  const [active, setActive] = useState(2);
  const layer = architectureLayers[active];
  return (
    <section id="architecture" className="dark-section relative bg-ink text-paper">
      <div className="lg:hidden"><StaticLoop /></div>
      <ScrollScene />
      <div className="section-shell pb-24 pt-24 md:pb-32 lg:pt-10">
        <SectionHeader
          index="03.1"
          eyebrow="System specification"
          title={<>Six planes.<br />One source of truth.</>}
          body="Responsibilities are separated by trust, not by fashion. Start as a modular monolith plus workers; the logical planes can later become services without changing their contracts."
          dark
          aside={
            <div className="dark-card p-5">
              <ScanSearch className="mb-4 h-5 w-5 text-acid" />
              <p className="text-xs leading-5 text-paper/50">Select a plane to inspect its responsibility and trust boundary.</p>
            </div>
          }
        />
        <Reveal className="mt-16 grid lg:grid-cols-12" y={55}>
          <div className="border-l border-t border-paper/15 lg:col-span-7">
            {architectureLayers.map((item, index) => (
              <button
                type="button"
                key={item.id}
                onClick={() => setActive(index)}
                className={cn(
                  "grid w-full grid-cols-[44px_1fr_auto] items-center gap-3 border-b border-r border-paper/15 px-5 py-5 text-left transition-colors md:px-7",
                  active === index ? "bg-acid text-ink" : "text-paper hover:bg-paper/[0.04]",
                )}
              >
                <span className={cn("mono text-[9px]", active === index ? "text-ink/45" : "text-paper/30")}>{item.id}</span>
                <div>
                  <h3 className="display text-xl tracking-[-0.025em] md:text-2xl">{item.name}</h3>
                  <p className={cn("mono mt-1 text-[8px] uppercase tracking-[0.1em]", active === index ? "text-ink/50" : "text-paper/35")}>{item.subtitle}</p>
                </div>
                <span className="text-xl">+</span>
              </button>
            ))}
          </div>
          <div className="border-b border-r border-t border-paper/15 bg-[#151812] p-6 md:p-9 lg:col-span-5">
            <AnimatePresence mode="wait" initial={false}>
              <motion.div
                key={layer.id}
                initial={{ opacity: 0, x: 20 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0, x: -12 }}
                transition={{ duration: 0.3 }}
              >
                <Tag dark>Trust boundary / {layer.id}</Tag>
                <h3 className="display mt-8 text-4xl tracking-[-0.045em]">{layer.name}</h3>
                <p className="mt-6 text-sm leading-7 text-paper/55">{layer.detail}</p>
                <div className="mt-8 space-y-3 border-t border-paper/10 pt-6">
                  {layer.items.map((item, index) => (
                    <div key={item} className="flex items-center gap-3">
                      <span className="mono text-[8px] text-acid">0{index + 1}</span>
                      <span className="mono text-[10px] uppercase tracking-[0.06em] text-paper/65">{item}</span>
                    </div>
                  ))}
                </div>
              </motion.div>
            </AnimatePresence>
          </div>
        </Reveal>
      </div>
    </section>
  );
}
