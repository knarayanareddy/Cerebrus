import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  AlertOctagon,
  CheckCircle2,
  Clock3,
  FileJson2,
  Network,
  ShieldCheck,
  ShieldQuestion,
  UserCheck2,
} from "lucide-react";
import { eventContract, repositoryTree, riskTiers, roeContract } from "../data";
import { cn } from "../utils/cn";
import { CodePanel, Reveal, SectionHeader, Tag } from "./Primitives";

type Decision = "ALLOW" | "REQUIRE_APPROVAL" | "DENY";
type Environment = "lab" | "staging" | "production";

type Evaluation = {
  decision: Decision;
  reasons: string[];
  explanations: string[];
  host: string;
};

function parseHost(input: string) {
  try {
    const value = input.trim();
    if (!value) return "";
    const withScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(value) ? value : `https://${value}`;
    return new URL(withScheme).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return "";
  }
}

function matches(host: string, rule: string) {
  const normalized = rule.trim().toLowerCase().replace(/\.$/, "");
  if (!normalized) return false;
  if (normalized.startsWith("*.")) {
    const suffix = normalized.slice(1);
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === normalized;
}

function evaluatePolicy(input: {
  target: string;
  scope: string;
  excluded: string;
  risk: string;
  environment: Environment;
  approved: boolean;
  secondApproval: boolean;
  withinWindow: boolean;
  rate: number;
}): Evaluation {
  const host = parseHost(input.target);
  const includes = input.scope.split(/[,\n]/).map((item) => item.trim()).filter(Boolean);
  const excludes = input.excluded.split(/[,\n]/).map((item) => item.trim()).filter(Boolean);
  const reasons: string[] = [];
  const explanations: string[] = [];
  let decision: Decision = "ALLOW";

  const require = (reason: string, explanation: string) => {
    if (decision === "ALLOW") decision = "REQUIRE_APPROVAL";
    reasons.push(reason);
    explanations.push(explanation);
  };
  const deny = (reason: string, explanation: string) => {
    decision = "DENY";
    reasons.push(reason);
    explanations.push(explanation);
  };

  if (!host) deny("TARGET_INVALID", "Enter a valid hostname or URL with a parseable host.");
  else {
    if (["localhost", "::1", "169.254.169.254", "metadata.google.internal"].includes(host) || host.startsWith("127.")) {
      deny("LOCAL_OR_METADATA_TARGET_DENIED", "This preview always denies loopback and cloud metadata destinations.");
    }
    if (excludes.some((rule) => matches(host, rule))) deny("TARGET_EXPLICITLY_EXCLUDED", "An exclusion wins over every include rule and approval.");
    else if (!includes.some((rule) => matches(host, rule))) deny("TARGET_OUTSIDE_ROE", "The host does not match any approved include rule.");
  }
  if (!input.withinWindow) deny("OUTSIDE_TEST_WINDOW", "No action is admitted outside the signed testing window.");
  if (input.risk === "R4") deny("PROHIBITED_ACTION_CLASS", "Destructive, persistent, evasive, and real-data exfiltration behavior is statically denied.");

  const cap = input.environment === "lab" ? 60 : input.environment === "staging" ? 15 : 5;
  if (input.rate > cap) deny("RATE_CEILING_EXCEEDED", `${input.environment} permits at most ${cap} requests/minute in this reference policy.`);

  if (input.risk === "R2" && (decision as Decision) !== "DENY") {
    if (!input.approved) require("R2_OPERATOR_APPROVAL_REQUIRED", "Active validation needs an approval bound to this exact normalized action.");
    if (input.environment === "production" && !input.secondApproval) require("PRODUCTION_SECOND_APPROVAL_REQUIRED", "Production-adjacent active validation needs a second authorized approver.");
  }
  if (input.risk === "R3" && (decision as Decision) !== "DENY") {
    if (input.environment !== "lab") deny("R3_LAB_ONLY", "Proof validation is restricted to a disposable lab in v1.");
    else {
      if (!input.approved) require("R3_OPERATOR_APPROVAL_REQUIRED", "Proof validation needs an explicit operator approval.");
      if (!input.secondApproval) require("R3_SECOND_APPROVAL_REQUIRED", "Proof validation also needs independent approval.");
    }
  }

  if (decision === "ALLOW") {
    reasons.push("ROE_AND_BUDGET_SATISFIED");
    explanations.push("The normalized preview action satisfies this browser policy configuration. A real runner must still recheck scope at dial time.");
  }
  return { decision, reasons, explanations, host };
}

async function sha256(value: string) {
  if (!globalThis.crypto?.subtle) return "unavailable-in-this-browser";
  const bytes = new TextEncoder().encode(value);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export default function PolicyLab() {
  const [target, setTarget] = useState("https://api.lab.example.com/health");
  const [scope, setScope] = useState("app.test.internal\n*.lab.example.com");
  const [excluded, setExcluded] = useState("payments.lab.example.com");
  const [risk, setRisk] = useState("R1");
  const [environment, setEnvironment] = useState<Environment>("lab");
  const [approved, setApproved] = useState(false);
  const [secondApproval, setSecondApproval] = useState(false);
  const [withinWindow, setWithinWindow] = useState(true);
  const [rate, setRate] = useState(10);
  const [hash, setHash] = useState("computing…");
  const [contract, setContract] = useState<"roe" | "event" | "tree">("roe");

  const evaluation = useMemo(
    () => evaluatePolicy({ target, scope, excluded, risk, environment, approved, secondApproval, withinWindow, rate }),
    [target, scope, excluded, risk, environment, approved, secondApproval, withinWindow, rate],
  );

  const normalizedAction = useMemo(() => ({
    target_host: evaluation.host || null,
    target_path: (() => { try { const value = target.trim(); return new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(value) ? value : `https://${value}`).pathname; } catch { return "/"; } })(),
    risk,
    environment,
    requests_per_minute: rate,
    roe_revision: 3,
    policy_version: "reference-policy-1",
  }), [target, evaluation.host, risk, environment, rate]);

  useEffect(() => {
    let live = true;
    sha256(JSON.stringify(normalizedAction)).then((value) => { if (live) setHash(value); });
    return () => { live = false; };
  }, [normalizedAction]);

  const eventPreview = JSON.stringify({
    preview: true,
    persisted: false,
    type: "action.decision.previewed",
    decision: evaluation.decision,
    reason_codes: evaluation.reasons,
    normalized_action: normalizedAction,
    approvals: { operator: approved, independent: secondApproval },
    within_test_window: withinWindow,
    action_hash: hash === "computing…" || hash === "unavailable-in-this-browser" ? hash : `sha256:${hash}`,
  }, null, 2);

  const applyScenario = (kind: "clean" | "scope" | "production" | "proof") => {
    if (kind === "clean") {
      setTarget("https://api.lab.example.com/health"); setRisk("R1"); setEnvironment("lab"); setApproved(false); setSecondApproval(false); setRate(10); setWithinWindow(true);
    } else if (kind === "scope") {
      setTarget("https://unapproved.example.net/"); setRisk("R1"); setEnvironment("lab"); setApproved(true); setSecondApproval(true); setRate(10); setWithinWindow(true);
    } else if (kind === "production") {
      setTarget("https://api.lab.example.com/"); setRisk("R2"); setEnvironment("production"); setApproved(true); setSecondApproval(false); setRate(5); setWithinWindow(true);
    } else {
      setTarget("https://api.lab.example.com/"); setRisk("R3"); setEnvironment("lab"); setApproved(true); setSecondApproval(true); setRate(4); setWithinWindow(true);
    }
  };

  const decisionStyle = evaluation.decision === "ALLOW"
    ? { color: "text-acid", border: "border-acid/35", bg: "bg-acid/[0.06]", Icon: CheckCircle2 }
    : evaluation.decision === "REQUIRE_APPROVAL"
      ? { color: "text-[#ffd37c]", border: "border-[#ffd37c]/35", bg: "bg-[#ffd37c]/[0.05]", Icon: ShieldQuestion }
      : { color: "text-[#ff8b73]", border: "border-[#ff8b73]/35", bg: "bg-[#ff8b73]/[0.05]", Icon: AlertOctagon };

  return (
    <section id="controls" className="dark-section grid-dark bg-ink py-24 text-paper md:py-32">
      <div className="section-shell">
        <SectionHeader
          index="05"
          eyebrow="Admission gate / local lab"
          title={<>Autonomy with<br />deterministic brakes.</>}
          body="Test the proposed reference semantics. This rule engine runs entirely in your browser: it sends no target traffic, grants no real approval, and persists no audit event. The production design repeats the decision at the tool broker and again at network dial time."
          dark
          aside={<div className="dark-card p-5"><ShieldCheck className="mb-4 h-5 w-5 text-acid" /><p className="text-xs leading-5 text-paper/50">An exclusion, policy error, or prohibited action always wins over model confidence and human approval.</p></div>}
        />

        <Reveal className="mt-10 flex flex-wrap gap-2" y={25}>
          <span className="mono mr-2 self-center text-[9px] uppercase tracking-[0.1em] text-paper/35">Load a scenario</span>
          {[
            ["clean", "In-scope passive"],
            ["scope", "Out-of-scope target"],
            ["production", "Production active test"],
            ["proof", "Lab proof + 2 approvals"],
          ].map(([key, label]) => (
            <button type="button" key={key} onClick={() => applyScenario(key as "clean" | "scope" | "production" | "proof")} className="mono border border-paper/15 px-3 py-2 text-[9px] uppercase tracking-[0.07em] text-paper/55 transition-colors hover:border-acid/50 hover:text-acid">{label}</button>
          ))}
        </Reveal>

        <div className="mt-6 grid items-start gap-5 xl:grid-cols-12">
          <Reveal className="border border-paper/15 bg-[#141712] xl:col-span-7" y={45}>
            <div className="flex items-center justify-between border-b border-paper/10 px-5 py-4 md:px-7">
              <span className="mono text-[9px] uppercase tracking-[0.12em] text-paper/45">Normalized action input</span>
              <Tag dark>Reference policy 1</Tag>
            </div>
            <div className="grid gap-5 p-5 md:grid-cols-2 md:p-7">
              <label className="md:col-span-2">
                <span className="mono text-[9px] uppercase tracking-[0.09em] text-paper/45">Target URL or hostname</span>
                <input value={target} onChange={(event) => setTarget(event.target.value)} className="mono mt-2 w-full border border-paper/15 bg-black/20 px-4 py-3 text-xs text-paper outline-none transition-colors focus:border-acid/60" spellCheck={false} />
              </label>
              <label>
                <span className="mono text-[9px] uppercase tracking-[0.09em] text-paper/45">RoE includes · one per line</span>
                <textarea value={scope} onChange={(event) => setScope(event.target.value)} rows={3} className="mono mt-2 w-full resize-none border border-paper/15 bg-black/20 px-4 py-3 text-xs leading-6 text-paper outline-none focus:border-acid/60" spellCheck={false} />
              </label>
              <label>
                <span className="mono text-[9px] uppercase tracking-[0.09em] text-paper/45">Explicit exclusions</span>
                <textarea value={excluded} onChange={(event) => setExcluded(event.target.value)} rows={3} className="mono mt-2 w-full resize-none border border-paper/15 bg-black/20 px-4 py-3 text-xs leading-6 text-paper outline-none focus:border-acid/60" spellCheck={false} />
              </label>
              <label>
                <span className="mono text-[9px] uppercase tracking-[0.09em] text-paper/45">Environment</span>
                <select value={environment} onChange={(event) => setEnvironment(event.target.value as Environment)} className="mono mt-2 w-full border border-paper/15 bg-[#10120f] px-4 py-3 text-xs text-paper outline-none focus:border-acid/60">
                  <option value="lab">Disposable lab</option><option value="staging">Staging</option><option value="production">Production-adjacent</option>
                </select>
              </label>
              <label>
                <span className="mono text-[9px] uppercase tracking-[0.09em] text-paper/45">Action risk</span>
                <select value={risk} onChange={(event) => setRisk(event.target.value)} className="mono mt-2 w-full border border-paper/15 bg-[#10120f] px-4 py-3 text-xs text-paper outline-none focus:border-acid/60">
                  {riskTiers.map((tier) => <option key={tier.id} value={tier.id}>{tier.id} — {tier.name}</option>)}
                </select>
              </label>
              <label className="md:col-span-2">
                <span className="mono flex items-center justify-between text-[9px] uppercase tracking-[0.09em] text-paper/45"><span>Configured request rate</span><span className="text-acid">{rate} req/min</span></span>
                <input type="range" min="1" max="80" value={rate} onChange={(event) => setRate(Number(event.target.value))} className="mt-4 w-full" />
                <span className="mono mt-2 block text-[8px] text-paper/30">Reference ceilings: lab 60 · staging 15 · production-adjacent 5</span>
              </label>
              <div className="grid gap-2 md:col-span-2 md:grid-cols-3">
                {[
                  { label: "Inside signed window", value: withinWindow, set: setWithinWindow, icon: Clock3 },
                  { label: "Operator approved", value: approved, set: setApproved, icon: UserCheck2 },
                  { label: "Independent approved", value: secondApproval, set: setSecondApproval, icon: ShieldCheck },
                ].map((control) => (
                  <label key={control.label} className={cn("flex cursor-pointer items-center gap-3 border p-3 transition-colors", control.value ? "border-acid/30 bg-acid/[0.05]" : "border-paper/12")}>
                    <input type="checkbox" checked={control.value} onChange={(event) => control.set(event.target.checked)} className="sr-only" />
                    <control.icon className={cn("h-4 w-4", control.value ? "text-acid" : "text-paper/30")} />
                    <span className="text-[11px] leading-4 text-paper/60">{control.label}</span>
                  </label>
                ))}
              </div>
            </div>
          </Reveal>

          <Reveal className={cn("border p-6 md:p-8 xl:col-span-5", decisionStyle.border, decisionStyle.bg)} y={45} delay={0.08}>
            <AnimatePresence mode="wait" initial={false}>
              <motion.div key={`${evaluation.decision}-${evaluation.reasons.join("-")}`} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -6 }} transition={{ duration: 0.22 }}>
                <div className="flex items-center justify-between">
                  <decisionStyle.Icon className={cn("h-7 w-7", decisionStyle.color)} />
                  <span className="mono text-[8px] uppercase tracking-[0.1em] text-paper/30">Local evaluation / not persisted</span>
                </div>
                <div className={cn("display mt-8 break-words text-[clamp(2.2rem,4vw,4rem)] leading-none tracking-[-0.05em]", decisionStyle.color)}>{evaluation.decision.replace(/_/g, "_\u200b")}</div>
                <div className="mono mt-4 text-[9px] uppercase tracking-[0.1em] text-paper/35">Resolved host: {evaluation.host || "invalid"}</div>
                <div className="mt-7 border-t border-paper/10 pt-5">
                  {evaluation.explanations.map((explanation, index) => (
                    <div key={explanation} className="mb-4 grid grid-cols-[25px_1fr] gap-2 last:mb-0">
                      <span className="mono pt-0.5 text-[8px] text-paper/25">0{index + 1}</span>
                      <div><div className={cn("mono text-[9px] leading-4", decisionStyle.color)}>{evaluation.reasons[index]}</div><p className="mt-1.5 text-xs leading-5 text-paper/50">{explanation}</p></div>
                    </div>
                  ))}
                </div>
              </motion.div>
            </AnimatePresence>
            <div className="mt-7 border-t border-paper/10 pt-5">
              <div className="mono flex items-center gap-2 text-[8px] uppercase tracking-[0.1em] text-paper/35"><Network className="h-3.5 w-3.5" /> Production-only next check</div>
              <p className="mt-3 text-xs leading-5 text-paper/45">The egress sidecar must re-resolve this host, compare every returned IP, repeat the scope decision for each redirect, and connect only to an admitted address. This lab intentionally performs none of those network operations.</p>
            </div>
          </Reveal>
        </div>

        <Reveal className="mt-5 grid lg:grid-cols-12" y={35}>
          <div className="border border-paper/15 bg-black/20 p-5 lg:col-span-4 lg:border-r-0">
            <FileJson2 className="mb-4 h-5 w-5 text-acid" />
            <h3 className="display text-xl">Preview decision event</h3>
            <p className="mt-3 text-xs leading-5 text-paper/45">The SHA-256 fingerprint is calculated locally from the normalized action. Approval values are inputs to this preview, not signed identities.</p>
            <div className="mono mt-5 break-all border-t border-paper/10 pt-4 text-[9px] leading-5 text-paper/35">sha256:{hash}</div>
          </div>
          <div className="lg:col-span-8"><CodePanel code={eventPreview} language="json / local decision preview" /></div>
        </Reveal>

        <Reveal className="mt-24" y={45}>
          <div className="grid gap-8 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <span className="mono text-[10px] uppercase tracking-[0.12em] text-acid">Policy taxonomy / proposed v1</span>
              <h3 className="display mt-4 text-4xl tracking-[-0.045em]">Five risk tiers.<br />No silent escalation.</h3>
              <p className="mt-5 text-sm leading-6 text-paper/45">These are product-design defaults, not upstream defaults. Each environment can narrow them, never broaden them through prompt text.</p>
            </div>
            <div className="border-l border-t border-paper/15 lg:col-span-8">
              {riskTiers.map((tier) => (
                <div key={tier.id} className="grid gap-3 border-b border-r border-paper/15 p-5 md:grid-cols-[48px_1fr_1.2fr] md:gap-5">
                  <span className={cn("display text-2xl", tier.id === "R4" ? "text-[#ff8b73]" : "text-acid")}>{tier.id}</span>
                  <div><h4 className="display text-lg">{tier.name}</h4><p className="mono mt-1 text-[8px] uppercase tracking-[0.08em] text-paper/35">{tier.autonomy}</p></div>
                  <div><p className="text-xs leading-5 text-paper/50">{tier.example}</p><p className="mt-2 text-[11px] leading-5 text-paper/35">{tier.control}</p></div>
                </div>
              ))}
            </div>
          </div>
        </Reveal>

        <Reveal className="mt-24" y={45}>
          <div className="mb-5 flex flex-wrap items-end justify-between gap-4">
            <div><span className="mono text-[10px] uppercase tracking-[0.12em] text-acid">Contracts before implementation</span><h3 className="display mt-3 text-4xl tracking-[-0.045em]">Copyable starting schemas.</h3></div>
            <div className="flex gap-2">
              {([["roe", "RoE"], ["event", "Run event"], ["tree", "Repo tree"]] as const).map(([key, label]) => (
                <button key={key} type="button" onClick={() => setContract(key)} className={cn("mono border px-3 py-2 text-[9px] uppercase", contract === key ? "border-acid bg-acid text-ink" : "border-paper/15 text-paper/50")}>{label}</button>
              ))}
            </div>
          </div>
          <AnimatePresence mode="wait" initial={false}>
            <motion.div key={contract} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }}>
              <CodePanel code={contract === "roe" ? roeContract : contract === "event" ? eventContract : repositoryTree} language={contract === "tree" ? "text" : "json"} />
            </motion.div>
          </AnimatePresence>
        </Reveal>
      </div>
    </section>
  );
}
