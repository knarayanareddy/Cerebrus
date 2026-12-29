// Pure finding-state helpers. Keep this file free of enums/namespaces so Node's
// type-stripping test runner can import it directly.

export const LEGAL_TRANSITIONS: Record<string, readonly string[]> = {
  DRAFT: ["TRIAGE", "FALSE_POSITIVE"],
  TRIAGE: ["VALIDATED", "FALSE_POSITIVE", "ACCEPTED_RISK", "CANNOT_CONFIRM"],
  VALIDATED: ["FIX_READY", "RETEST_REQUIRED", "FALSE_POSITIVE", "ACCEPTED_RISK", "CANNOT_CONFIRM"],
  FIX_READY: ["RETEST_REQUIRED"],
  RETEST_REQUIRED: ["FIXED", "VALIDATED", "CANNOT_CONFIRM"],
  CANNOT_CONFIRM: ["TRIAGE"],
  FIXED: [],
  FALSE_POSITIVE: [],
  ACCEPTED_RISK: [],
};

export const TERMINAL_FINDING_STATUSES: readonly string[] = ["FIXED", "FALSE_POSITIVE", "ACCEPTED_RISK"];

export const CONFIRMED_STATUSES: readonly string[] = ["VALIDATED", "FIX_READY", "RETEST_REQUIRED", "FIXED"];

export const SEVERITIES: readonly string[] = ["critical", "high", "medium", "low", "info"];

export const FINDING_STATUSES: readonly string[] = [
  "DRAFT",
  "TRIAGE",
  "VALIDATED",
  "FIX_READY",
  "RETEST_REQUIRED",
  "FIXED",
  "FALSE_POSITIVE",
  "ACCEPTED_RISK",
  "CANNOT_CONFIRM",
];

/** Allowed next states for a finding status. Unknown statuses have no moves. */
export function nextStatuses(status: string): string[] {
  const list = LEGAL_TRANSITIONS[status];
  return list ? [...list] : [];
}

/**
 * Transitions owned by automated verification. The control plane rejects them on
 * the generic transition endpoint (409 TRANSITION_REQUIRES_AUTOMATION), so the
 * console never offers them as manual buttons.
 */
export const AUTOMATION_ONLY_TRANSITIONS: Readonly<Record<string, readonly string[]>> = {
  TRIAGE: ["VALIDATED"],
  RETEST_REQUIRED: ["FIXED"],
};

export function isAutomationOnlyTransition(from: string, to: string): boolean {
  return (AUTOMATION_ONLY_TRANSITIONS[from] || []).includes(to);
}

/** Targets of a status that only the Verifier or the retest worker may set. */
export function automationOnlyTargets(status: string): string[] {
  return [...(AUTOMATION_ONLY_TRANSITIONS[status] || [])];
}

/** Legal next states a human may request through the transition API. */
export function humanNextStatuses(status: string): string[] {
  return nextStatuses(status).filter((target) => !isAutomationOnlyTransition(status, target));
}

export function canRequestTransition(role: string, from: string, to: string): boolean {
  return (
    canTransition(role) &&
    nextStatuses(from).includes(to) &&
    !isAutomationOnlyTransition(from, to)
  );
}

export function isTerminalStatus(status: string): boolean {
  return TERMINAL_FINDING_STATUSES.includes(status);
}

export function isConfirmedStatus(status: string): boolean {
  return CONFIRMED_STATUSES.includes(status);
}

export function canRead(_role: string): boolean {
  return true;
}

/** Operator and admin can start/control runs and request remediation/retest. */
export function canRun(role: string): boolean {
  return role === "operator" || role === "admin";
}

/** Operator, approver and admin can request finding transitions. */
export function canTransition(role: string): boolean {
  return role === "operator" || role === "approver" || role === "admin";
}

/** Only approver and admin can approve stored actions. */
export function canApprove(role: string): boolean {
  return role === "approver" || role === "admin";
}

/** Roles allowed to use a lifecycle action for a finding status. */
export function transitionAllowed(role: string, status: string): boolean {
  return canTransition(role) && humanNextStatuses(status).length > 0;
}

/** Only admins may manage users and API tokens. */
export function canAdmin(role: string): boolean {
  return role === "admin";
}

export function severityRank(severity: string): number {
  const idx = SEVERITIES.indexOf(severity.toLowerCase());
  return idx === -1 ? SEVERITIES.length : idx;
}

/** True when a finding matches the console filter fields (empty filter = any). */
export function matchesFindingFilter(
  finding: Record<string, unknown>,
  filters: { status?: string; severity?: string; search?: string },
): boolean {
  if (filters.status && String(finding.status || "") !== filters.status) {
    return false;
  }
  if (filters.severity && String(finding.severity || "") !== filters.severity) {
    return false;
  }
  const search = (filters.search || "").trim().toLowerCase();
  if (search) {
    const haystack = [
      finding.title,
      finding.asset,
      finding.vulnerability_class,
      finding.finding_id,
    ]
      .map((v) => String(v || "").toLowerCase())
      .join(" ");
    if (!haystack.includes(search)) {
      return false;
    }
  }
  return true;
}

/** Count items by a string field; unknown/missing values become "UNKNOWN". */
export function countBy(items: Record<string, unknown>[], field: string): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of items) {
    const raw = item[field];
    const key = raw === undefined || raw === null || raw === "" ? "UNKNOWN" : String(raw);
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

export function shortId(value: unknown, max = 14): string {
  const text = String(value ?? "");
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

export function formatTime(value: unknown): string {
  if (value === undefined || value === null || value === "") {
    return "—";
  }
  const date = new Date(String(value));
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}
