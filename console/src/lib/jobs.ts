// Pure job helpers. Keep this file free of enums/namespaces so Node's
// type-stripping test runner can import it directly.

export interface JobInfo {
  job_id?: string;
  kind?: string;
  status?: string;
  attempts?: number;
  worker_id?: string | null;
  error?: string | null;
  created_at?: string;
  started_at?: string | null;
  finished_at?: string | null;
  lease_expires_at?: string | null;
}

export const TERMINAL_JOB_STATUSES: readonly string[] = ["DONE", "FAILED", "CANCELLED"];

/** Accept both `{job: {...}}` and a flat job object from GET /api/v1/jobs/{id}. */
export function normalizeJob(payload: unknown): JobInfo {
  if (payload && typeof payload === "object") {
    const obj = payload as Record<string, unknown>;
    if (obj.job && typeof obj.job === "object") {
      return { ...(obj.job as Record<string, unknown>) } as JobInfo;
    }
    return { ...obj } as JobInfo;
  }
  return {};
}

export function isTerminalJob(job: JobInfo): boolean {
  return TERMINAL_JOB_STATUSES.includes(String(job.status || "").toUpperCase());
}

export function jobTone(status: string): string {
  const key = String(status || "").toUpperCase();
  if (key === "DONE") return "ok";
  if (key === "FAILED" || key === "CANCELLED") return "bad";
  if (key === "RUNNING" || key === "QUEUED") return "warn";
  return "neutral";
}
