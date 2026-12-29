import { useCallback, useEffect, useRef, useState } from "react";
import {
  AnimatePresence,
  MotionConfig,
  motion,
  useScroll,
  useSpring,
} from "framer-motion";
import {
  ArrowUp,
  Check,
  Clipboard,
  Download,
  Menu,
  ShieldCheck,
  X,
} from "lucide-react";
import ArchitectureScene from "./components/ArchitectureScene";
import Decision from "./components/Decision";
import Evaluation from "./components/Evaluation";
import Hero from "./components/Hero";
import PolicyLab from "./components/PolicyLab";
import RepoExplorer from "./components/RepoExplorer";
import Roadmap from "./components/Roadmap";
import { phases } from "./data";
import { buildMarkdownBrief, type ChecklistState } from "./utils/brief";
import { cn } from "./utils/cn";

const navItems = [
  { id: "decision", label: "Decision" },
  { id: "sources", label: "Source map" },
  { id: "architecture", label: "Architecture" },
  { id: "roadmap", label: "Roadmap" },
  { id: "controls", label: "Controls" },
  { id: "evaluation", label: "Evaluation" },
];

function loadChecklist(): ChecklistState {
  try {
    const stored = localStorage.getItem("aegis-roadmap-checklist-v1");
    return stored ? JSON.parse(stored) : {};
  } catch {
    return {};
  }
}

export default function App() {
  const [checklist, setChecklist] = useState<ChecklistState>(loadChecklist);
  const [menuOpen, setMenuOpen] = useState(false);
  const [activeSection, setActiveSection] = useState("");
  const [toast, setToast] = useState("");
  const toastTimer = useRef<number | undefined>(undefined);
  const { scrollYProgress } = useScroll();
  const progress = useSpring(scrollYProgress, { stiffness: 130, damping: 28, mass: 0.3 });

  useEffect(() => {
    try {
      localStorage.setItem("aegis-roadmap-checklist-v1", JSON.stringify(checklist));
    } catch {
      // The checklist still works in memory when browser storage is unavailable.
    }
  }, [checklist]);

  useEffect(() => {
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((entry) => entry.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        if (visible[0]?.target.id) setActiveSection(visible[0].target.id);
      },
      { rootMargin: "-18% 0px -62% 0px", threshold: [0, 0.1, 0.3] },
    );
    navItems.forEach((item) => {
      const element = document.getElementById(item.id);
      if (element) observer.observe(element);
    });
    return () => observer.disconnect();
  }, []);

  useEffect(() => () => window.clearTimeout(toastTimer.current), []);

  const notify = useCallback((message: string) => {
    window.clearTimeout(toastTimer.current);
    setToast(message);
    toastTimer.current = window.setTimeout(() => setToast(""), 3200);
  }, []);

  const downloadBrief = useCallback(() => {
    const markdown = buildMarkdownBrief(checklist);
    const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "aegis-implementation-brief.md";
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    notify(`Downloaded full brief · ${(new TextEncoder().encode(markdown).length / 1024).toFixed(0)} KB Markdown`);
  }, [checklist, notify]);

  const copyBrief = useCallback(async () => {
    const markdown = buildMarkdownBrief(checklist);
    try {
      await navigator.clipboard.writeText(markdown);
    } catch {
      const area = document.createElement("textarea");
      area.value = markdown;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    notify("Complete implementation brief copied to clipboard");
  }, [checklist, notify]);

  const toggleCheck = useCallback((key: string) => {
    setChecklist((current) => ({ ...current, [key]: !current[key] }));
  }, []);

  const completed = Object.values(checklist).filter(Boolean).length;
  const totalChecks = phases.reduce((sum, phase) => sum + phase.dod.length, 0);
  const totalSteps = phases.reduce((sum, phase) => sum + phase.tasks.reduce((taskSum, task) => taskSum + task.steps.length, 0), 0);

  return (
    <MotionConfig reducedMotion="user">
      <div className="min-h-screen bg-ink">
        <motion.div className="fixed inset-x-0 top-0 z-[80] h-[2px] origin-left bg-acid" style={{ scaleX: progress }} />
        <header className="fixed inset-x-0 top-0 z-[70] border-b border-paper/10 bg-ink/85 text-paper backdrop-blur-xl">
          <div className="section-shell flex h-[72px] items-center justify-between">
            <a href="#top" className="group flex items-center gap-3" aria-label="Aegis dossier home">
              <span className="flex h-8 w-8 items-center justify-center border border-acid/45 bg-acid/5 transition-colors group-hover:bg-acid group-hover:text-ink">
                <ShieldCheck className="h-4 w-4 text-acid transition-colors group-hover:text-ink" />
              </span>
              <span>
                <span className="display block text-[17px] font-semibold leading-none tracking-[-0.03em]">AEGIS</span>
                <span className="mono mt-1 block text-[7px] uppercase tracking-[0.15em] text-paper/35">Agent architecture / 01</span>
              </span>
            </a>

            <nav className="hidden items-center gap-6 xl:flex" aria-label="Primary navigation">
              {navItems.map((item) => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  className={cn(
                    "mono relative py-2 text-[9px] uppercase tracking-[0.09em] transition-colors",
                    activeSection === item.id ? "text-acid" : "text-paper/45 hover:text-paper",
                  )}
                >
                  {item.label}
                  {activeSection === item.id && <motion.span layoutId="active-nav" className="absolute inset-x-0 bottom-0 h-px bg-acid" />}
                </a>
              ))}
            </nav>

            <div className="flex items-center gap-2">
              <button type="button" onClick={downloadBrief} className="mono hidden min-h-[38px] items-center gap-2 border border-paper/20 px-4 text-[9px] uppercase tracking-[0.08em] transition-colors hover:border-acid hover:text-acid sm:flex">
                <Download className="h-3.5 w-3.5" /> Export brief
              </button>
              <button type="button" onClick={() => setMenuOpen((open) => !open)} className="flex h-10 w-10 items-center justify-center border border-paper/15 xl:hidden" aria-expanded={menuOpen} aria-label="Toggle navigation">
                {menuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
              </button>
            </div>
          </div>
          <AnimatePresence>
            {menuOpen && (
              <motion.nav
                initial={{ opacity: 0, height: 0 }}
                animate={{ opacity: 1, height: "auto" }}
                exit={{ opacity: 0, height: 0 }}
                transition={{ duration: 0.28 }}
                className="overflow-hidden border-t border-paper/10 bg-ink xl:hidden"
                aria-label="Mobile navigation"
              >
                <div className="section-shell grid py-3 sm:grid-cols-2">
                  {navItems.map((item, index) => (
                    <a key={item.id} href={`#${item.id}`} onClick={() => setMenuOpen(false)} className="flex items-center justify-between border-b border-paper/10 py-4 text-sm text-paper/65 hover:text-acid">
                      <span>{item.label}</span><span className="mono text-[8px] text-paper/25">0{index + 1}</span>
                    </a>
                  ))}
                  <button type="button" onClick={() => { downloadBrief(); setMenuOpen(false); }} className="btn-primary mt-4 sm:col-span-2 sm:hidden"><Download className="h-4 w-4" /> Export full brief</button>
                </div>
              </motion.nav>
            )}
          </AnimatePresence>
        </header>

        <main>
          <Hero onExport={downloadBrief} />

          <div className="marquee-wrap overflow-hidden border-y border-ink/20 bg-acid py-3 text-ink" aria-label="Core architecture themes">
            <div className="marquee-track flex">
              {[0, 1].map((copy) => (
                <div key={copy} className="flex shrink-0" aria-hidden={copy === 1}>
                  {["DECEPTICON / OPPLAN + SPECIALISTS", "PENTAGI / DURABILITY + SUPERVISION", "ARTEX / EVIDENCE + ENFORCEMENT", "STRIX / DEVELOPER LOOP + VALIDATION", "AEGIS / AUTHORIZE · PROVE · FIX · RETEST"].map((item) => (
                    <span key={`${copy}-${item}`} className="mono flex items-center whitespace-nowrap text-[9px] font-semibold uppercase tracking-[0.11em]"><span className="px-7">{item}</span><span className="h-1 w-1 rounded-full bg-ink/40" /></span>
                  ))}
                </div>
              ))}
            </div>
          </div>

          <Decision />
          <RepoExplorer />
          <ArchitectureScene />
          <Roadmap checklist={checklist} onToggle={toggleCheck} onReset={() => setChecklist({})} onExport={downloadBrief} />
          <PolicyLab />
          <Evaluation />

          <section className="noise relative flex min-h-[88vh] items-center overflow-hidden bg-ink py-24 text-paper">
            <div className="grid-dark radial-fade absolute inset-0 opacity-70" />
            <div className="hero-vignette absolute inset-0" />
            <div className="section-shell relative z-10">
              <div className="grid gap-10 lg:grid-cols-12">
                <div className="lg:col-span-8">
                  <motion.div initial={{ opacity: 0, y: 15 }} whileInView={{ opacity: 1, y: 0 }} viewport={{ once: true }} className="mono flex items-center gap-3 text-[9px] uppercase tracking-[0.14em] text-acid">
                    <span className="h-px w-10 bg-acid" /> The build brief / ready for your agent
                  </motion.div>
                  <h2 className="display mt-8 text-[clamp(4rem,9.5vw,10rem)] font-medium leading-[0.79] tracking-[-0.075em]">
                    {["Authorize.", "Prove.", "Fix."].map((word, index) => (
                      <span key={word} className="block overflow-hidden pb-[0.08em]">
                        <motion.span
                          className={index === 2 ? "block text-acid" : "block"}
                          initial={{ y: "110%" }}
                          whileInView={{ y: 0 }}
                          viewport={{ once: true, amount: 0.5 }}
                          transition={{ duration: 0.85, delay: index * 0.09, ease: [0.2, 0.75, 0.2, 1] }}
                        >{word}</motion.span>
                      </span>
                    ))}
                  </h2>
                </div>
                <div className="flex flex-col justify-end lg:col-span-4">
                  <p className="pretty max-w-md text-sm leading-7 text-paper/55">Give your implementing agent the complete architecture—not a vague request to “combine four tools.” The export contains every source extraction decision, {totalSteps} implementation sub-steps, {totalChecks} definition-of-done checks, schemas, release gates, and your local checklist state.</p>
                  <div className="mt-8 flex flex-wrap gap-3">
                    <button type="button" onClick={downloadBrief} className="btn-primary"><Download className="h-4 w-4" /> Download .md</button>
                    <button type="button" onClick={copyBrief} className="btn-secondary"><Clipboard className="h-4 w-4" /> Copy brief</button>
                  </div>
                  <div className="mono mt-6 grid grid-cols-3 border-t border-paper/10 pt-5 text-[8px] uppercase leading-4 tracking-[0.08em] text-paper/35">
                    <span>12<br />phases</span><span>{totalSteps}<br />sub-steps</span><span>{completed}/{totalChecks}<br />checks marked</span>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </main>

        <footer className="border-t border-paper/10 bg-ink py-8 text-paper">
          <div className="section-shell grid gap-6 md:grid-cols-12 md:items-end">
            <div className="md:col-span-5">
              <div className="display text-xl font-semibold">AEGIS / BUILD DOSSIER</div>
              <p className="mt-3 max-w-lg text-[11px] leading-5 text-paper/35">For systems you own or have explicit written authorization to assess. Architecture guidance only; independently review upstream code, current licenses, deployment controls, and legal obligations.</p>
            </div>
            <div className="mono text-[8px] uppercase leading-5 tracking-[0.08em] text-paper/30 md:col-span-4">Independent architectural synthesis.<br />Not affiliated with the four upstream projects.</div>
            <div className="md:col-span-3 md:text-right"><a href="#top" className="mono inline-flex items-center gap-2 text-[9px] uppercase tracking-[0.1em] text-paper/50 hover:text-acid">Back to top <ArrowUp className="h-3.5 w-3.5" /></a></div>
          </div>
        </footer>

        <AnimatePresence>
          {toast && (
            <motion.div
              role="status"
              initial={{ opacity: 0, y: 25, scale: 0.97 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 15, scale: 0.98 }}
              style={{ x: "-50%" }}
              className="fixed bottom-5 left-1/2 z-[100] flex w-[calc(100%-32px)] max-w-lg items-center gap-3 border border-acid/35 bg-[#1b2115] px-5 py-4 text-paper shadow-2xl"
            >
              <span className="flex h-7 w-7 shrink-0 items-center justify-center bg-acid text-ink"><Check className="h-4 w-4" /></span>
              <span className="mono text-[10px] leading-5 text-paper/75">{toast}</span>
              <button type="button" onClick={() => setToast("")} className="ml-auto text-paper/40 hover:text-paper" aria-label="Dismiss notification"><X className="h-4 w-4" /></button>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}
