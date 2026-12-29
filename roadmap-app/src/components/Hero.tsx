import { useRef } from "react";
import { motion, useReducedMotion, useScroll, useTransform } from "framer-motion";
import { ArrowDown, ArrowRight, Download, FileCheck2, GitBranch, ShieldCheck } from "lucide-react";

function Topology() {
  const nodes = [
    { x: 72, y: 88, color: "#ff6b4a", label: "DECEPTICON", sub: "OPPLAN / SKILLS", delay: "0s" },
    { x: 362, y: 88, color: "#c9f66f", label: "PENTAGI", sub: "FLOW / MEMORY", delay: "-1.2s" },
    { x: 72, y: 390, color: "#7cdff2", label: "ARTEX", sub: "POLICY / PROOF", delay: "-2s" },
    { x: 362, y: 390, color: "#c4a7ff", label: "STRIX", sub: "CLI / CI / FIX", delay: "-0.6s" },
  ];
  return (
    <div className="relative aspect-[1.02] w-full overflow-hidden border border-paper/15 bg-[#121510]/80">
      <div className="grid-dark absolute inset-0 opacity-70" />
      <div className="scan-line absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-acid to-transparent shadow-[0_0_20px_#c9f66f]" />
      <div className="absolute left-4 top-4 flex items-center gap-2">
        <span className="h-1.5 w-1.5 rounded-full bg-acid shadow-[0_0_12px_#c9f66f]" />
        <span className="mono text-[9px] uppercase tracking-[0.16em] text-paper/55">Composition map / not a live system</span>
      </div>
      <span className="mono absolute right-4 top-4 text-[9px] text-paper/30">FIG. 00</span>
      <svg viewBox="0 0 434 478" className="absolute inset-0 h-full w-full" role="img" aria-label="Four repositories feed a policy, evidence, and remediation core">
        <defs>
          <radialGradient id="coreFill">
            <stop offset="0%" stopColor="#c9f66f" stopOpacity=".15" />
            <stop offset="100%" stopColor="#c9f66f" stopOpacity="0" />
          </radialGradient>
        </defs>
        <circle cx="217" cy="239" r="100" fill="url(#coreFill)" />
        <g className="spin-slow" style={{ transformOrigin: "217px 239px" }}>
          <circle cx="217" cy="239" r="82" fill="none" stroke="#c9f66f" strokeOpacity=".25" strokeDasharray="1 8" />
          <circle cx="217" cy="157" r="3" fill="#c9f66f" />
        </g>
        <circle cx="217" cy="239" r="62" fill="#10120f" stroke="#c9f66f" strokeOpacity=".5" />
        <circle cx="217" cy="239" r="48" fill="none" stroke="#f2f1e9" strokeOpacity=".12" />
        {nodes.map((node) => (
          <g key={node.label}>
            <path
              d={`M ${node.x + 36} ${node.y + 26} Q ${node.x < 217 ? 140 : 294} 239 217 239`}
              fill="none"
              stroke={node.color}
              strokeOpacity=".3"
              className="flow-line"
            />
            <circle cx={node.x + 36} cy={node.y + 26} r="18" fill={node.color} fillOpacity=".07" />
            <circle cx={node.x + 36} cy={node.y + 26} r="4" fill={node.color} className="pulse-node" style={{ animationDelay: node.delay }} />
            <text x={node.x + 36} y={node.y + 61} textAnchor="middle" fill="#f2f1e9" fontSize="9" fontFamily="JetBrains Mono" letterSpacing=".5">
              {node.label}
            </text>
            <text x={node.x + 36} y={node.y + 75} textAnchor="middle" fill="#f2f1e9" fillOpacity=".38" fontSize="7" fontFamily="JetBrains Mono">
              {node.sub}
            </text>
          </g>
        ))}
        <text x="217" y="230" textAnchor="middle" fill="#c9f66f" fontSize="10" fontFamily="JetBrains Mono" letterSpacing="1.5">AEGIS</text>
        <text x="217" y="248" textAnchor="middle" fill="#f2f1e9" fontSize="8" fontFamily="JetBrains Mono">POLICY · PROOF</text>
        <text x="217" y="261" textAnchor="middle" fill="#f2f1e9" fillOpacity=".45" fontSize="7" fontFamily="JetBrains Mono">FIX · RETEST</text>
      </svg>
      <div className="absolute inset-x-4 bottom-4 grid grid-cols-3 border-t border-paper/10 pt-3">
        {["AUTHORIZED", "EVIDENCED", "REVERSIBLE"].map((item) => (
          <span key={item} className="mono text-center text-[7px] tracking-[0.12em] text-paper/40">{item}</span>
        ))}
      </div>
    </div>
  );
}

const lineVariants = {
  hidden: { y: "115%", rotate: 2 },
  visible: (index: number) => ({
    y: "0%",
    rotate: 0,
    transition: { duration: 1, delay: 0.18 + index * 0.12, ease: [0.2, 0.75, 0.2, 1] as const },
  }),
};

export default function Hero({ onExport }: { onExport: () => void }) {
  const ref = useRef<HTMLElement>(null);
  const reduced = useReducedMotion();
  const { scrollYProgress } = useScroll({ target: ref, offset: ["start start", "end start"] });
  const visualY = useTransform(scrollYProgress, [0, 1], [0, 170]);
  const visualScale = useTransform(scrollYProgress, [0, 1], [1, 0.82]);
  const contentY = useTransform(scrollYProgress, [0, 1], [0, 90]);
  const fade = useTransform(scrollYProgress, [0, 0.82], [1, 0.12]);
  const gridY = useTransform(scrollYProgress, [0, 1], [0, 100]);

  return (
    <section ref={ref} id="top" className="noise relative flex min-h-[100svh] flex-col overflow-hidden bg-ink text-paper">
      <motion.div className="grid-dark radial-fade absolute -inset-20 opacity-80" style={reduced ? undefined : { y: gridY }} />
      <div className="hero-vignette pointer-events-none absolute inset-0" />
      <div className="text-stroke-dark display pointer-events-none absolute -right-4 top-[16%] hidden text-[20vw] font-semibold leading-none tracking-[-0.08em] opacity-30 xl:block">
        04
      </div>

      <div className="section-shell relative z-10 grid flex-1 items-center gap-10 pb-12 pt-32 lg:grid-cols-12 lg:gap-6 lg:pb-10 lg:pt-28">
        <motion.div className="lg:col-span-8" style={reduced ? undefined : { y: contentY, opacity: fade }}>
          <motion.div
            initial={reduced ? false : { opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.6 }}
            className="mb-7 flex flex-wrap items-center gap-3"
          >
            <span className="mono border border-acid/35 bg-acid/5 px-3 py-1.5 text-[9px] uppercase tracking-[0.16em] text-acid">
              Aegis / engineering dossier 01
            </span>
            <span className="mono text-[9px] uppercase tracking-[0.14em] text-paper/35">Authorized systems · defensive mission</span>
          </motion.div>

          <h1 className="display text-[clamp(2.65rem,7.2vw,7.2rem)] font-medium leading-[0.82] tracking-[-0.07em]">
            {["Build the agent", "that finds it.", "Proves it. Fixes it."].map((line, index) => (
              <span key={line} className="block overflow-hidden pb-[0.09em]">
                <motion.span
                  className={index === 2 ? "block text-[0.82em] text-acid" : "block"}
                  custom={index}
                  variants={lineVariants}
                  initial={reduced ? false : "hidden"}
                  animate="visible"
                >
                  {line}
                </motion.span>
              </span>
            ))}
          </h1>

          <motion.div
            initial={reduced ? false : { opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.8, delay: 0.68 }}
            className="mt-8 grid gap-7 border-t border-paper/15 pt-6 md:grid-cols-[1fr_auto] md:items-end"
          >
            <p className="pretty max-w-2xl text-sm leading-6 text-paper/60 md:text-base md:leading-7">
              A source-level blueprint combining <span className="text-paper">Decepticon, PentAGI, ARTEX, and Strix</span> into one policy-constrained red-team platform—with durable execution, independently reviewable evidence, and verified remediation.
            </p>
            <div className="flex flex-wrap gap-3">
              <a href="#decision" className="btn-primary">
                Read the decision <ArrowDown className="h-4 w-4" />
              </a>
              <button type="button" onClick={onExport} className="btn-secondary">
                <Download className="h-4 w-4" /> Build brief
              </button>
            </div>
          </motion.div>
        </motion.div>

        <motion.div
          className="hidden origin-center lg:col-span-4 lg:block lg:pl-5"
          initial={reduced ? false : { opacity: 0, scale: 0.88, clipPath: "inset(12% 12% 12% 12%)" }}
          animate={{ opacity: 1, scale: 1, clipPath: "inset(0% 0% 0% 0%)" }}
          transition={{ duration: 1.15, delay: 0.45, ease: [0.2, 0.75, 0.25, 1] }}
          style={reduced ? undefined : { y: visualY, scale: visualScale }}
        >
          <Topology />
        </motion.div>
      </div>

      <motion.div
        initial={reduced ? false : { opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 1, duration: 0.8 }}
        className="section-shell relative z-10 border-t border-paper/15"
      >
        <div className="grid grid-cols-2 md:grid-cols-4">
          {[
            { icon: GitBranch, value: "04", label: "Source systems mapped" },
            { icon: FileCheck2, value: "12", label: "Gated delivery phases" },
            { icon: ShieldCheck, value: "03", label: "Independent policy layers" },
            { icon: ArrowRight, value: "01", label: "Vertical slice before scale" },
          ].map((stat, index) => (
            <div key={stat.label} className={`flex items-center gap-4 py-5 ${index > 0 ? "md:border-l md:border-paper/10 md:pl-6" : ""} ${index % 2 === 1 ? "border-l border-paper/10 pl-4 md:pl-6" : ""} ${index > 1 ? "border-t border-paper/10 md:border-t-0" : ""}`}>
              <stat.icon className="hidden h-4 w-4 text-acid/70 sm:block" />
              <div>
                <div className="display text-2xl leading-none">{stat.value}</div>
                <div className="mono mt-1.5 text-[8px] uppercase tracking-[0.1em] text-paper/40">{stat.label}</div>
              </div>
            </div>
          ))}
        </div>
      </motion.div>
    </section>
  );
}
