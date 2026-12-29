import { useState, type ReactNode } from "react";
import { motion, useReducedMotion } from "framer-motion";
import { ArrowUpRight, Check, Copy } from "lucide-react";
import { cn } from "../utils/cn";

export function Reveal({
  children,
  className,
  delay = 0,
  y = 42,
}: {
  children: ReactNode;
  className?: string;
  delay?: number;
  y?: number;
}) {
  const reduced = useReducedMotion();
  return (
    <motion.div
      className={className}
      initial={reduced ? false : { opacity: 0, y, clipPath: "inset(0 0 16% 0)" }}
      whileInView={reduced ? undefined : { opacity: 1, y: 0, clipPath: "inset(0 0 0% 0)" }}
      viewport={{ once: true, amount: 0.16 }}
      transition={{ duration: 0.78, delay, ease: [0.2, 0.75, 0.25, 1] }}
    >
      {children}
    </motion.div>
  );
}

export function SectionHeader({
  index,
  eyebrow,
  title,
  body,
  dark = false,
  aside,
}: {
  index: string;
  eyebrow: string;
  title: ReactNode;
  body?: string;
  dark?: boolean;
  aside?: ReactNode;
}) {
  return (
    <div className="grid gap-8 border-t border-current/20 pt-5 lg:grid-cols-12 lg:gap-6">
      <Reveal className="lg:col-span-3">
        <div className="flex items-center gap-3">
          <span className={cn("mono text-[11px]", dark ? "text-acid" : "text-[#587a2e]")}>{index}</span>
          <span className="h-px w-8 bg-current/30" />
          <span className="mono text-[10px] uppercase tracking-[0.16em] opacity-60">{eyebrow}</span>
        </div>
      </Reveal>
      <Reveal className="lg:col-span-6" delay={0.06}>
        <h2 className="display balance text-[clamp(2.35rem,5vw,5.4rem)] font-medium leading-[0.95] tracking-[-0.055em]">
          {title}
        </h2>
        {body && <p className="pretty mt-6 max-w-2xl text-[15px] leading-7 opacity-65 md:text-base">{body}</p>}
      </Reveal>
      {aside && (
        <Reveal className="lg:col-span-3 lg:pl-6" delay={0.12}>
          {aside}
        </Reveal>
      )}
    </div>
  );
}

export function Tag({ children, dark = false, className }: { children: ReactNode; dark?: boolean; className?: string }) {
  return (
    <span
      className={cn(
        "mono inline-flex items-center border px-2.5 py-1 text-[9px] uppercase leading-4 tracking-[0.1em]",
        dark ? "border-paper/15 text-paper/60" : "border-ink/15 text-ink/60",
        className,
      )}
    >
      {children}
    </span>
  );
}

export function ExternalTextLink({ href, children, dark = false }: { href: string; children: ReactNode; dark?: boolean }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className={cn(
        "link-line mono inline-flex items-center gap-2 text-[10px] uppercase tracking-[0.1em]",
        dark ? "text-paper/65 hover:text-paper" : "text-ink/65 hover:text-ink",
      )}
    >
      {children}
      <ArrowUpRight className="h-3.5 w-3.5" />
    </a>
  );
}

export function CopyButton({ text, dark = true, label = "Copy" }: { text: string; dark?: boolean; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };
  return (
    <button
      type="button"
      onClick={copy}
      className={cn(
        "mono inline-flex items-center gap-2 border px-3 py-2 text-[9px] uppercase tracking-[0.1em] transition-colors",
        dark ? "border-paper/15 text-paper/60 hover:border-paper/40 hover:text-paper" : "border-ink/15 text-ink/60 hover:border-ink/40 hover:text-ink",
      )}
      aria-live="polite"
    >
      {copied ? <Check className="h-3.5 w-3.5 text-acid" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? "Copied" : label}
    </button>
  );
}

export function CodePanel({ code, language = "json", dark = true }: { code: string; language?: string; dark?: boolean }) {
  return (
    <div className={cn("border", dark ? "border-paper/15 bg-black/20" : "border-ink/15 bg-ink text-paper")}>
      <div className={cn("flex items-center justify-between border-b px-4 py-2", dark ? "border-paper/10" : "border-paper/10")}>
        <span className="mono text-[9px] uppercase tracking-[0.12em] opacity-45">{language} / illustrative contract</span>
        <CopyButton text={code} dark />
      </div>
      <pre className="code-scroll mono max-h-[480px] overflow-auto p-5 text-[11px] leading-6 md:text-xs">
        <code>{code}</code>
      </pre>
    </div>
  );
}
