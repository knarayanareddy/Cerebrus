import { useCallback, useEffect, useRef, useState } from "react";
import { api, errorText, post } from "../api";
import { canRun, formatTime } from "../lib/lifecycle";
import { isTerminalJob, jobTone, normalizeJob, type JobInfo } from "../lib/jobs";
import type { User } from "../types";
import { Badge } from "./ui";

interface JobStatusProps {
  jobId: string | null;
  user: User;
  /** Called once when the job reaches a terminal state (DONE, FAILED, CANCELLED). */
  onDone?: (job: JobInfo) => void;
  compact?: boolean;
}

const POLL_MS = 1000;
const MAX_POLLS = 120;

/**
 * Polls GET /api/v1/jobs/{id} and shows queued / running / done / failed with the
 * worker error. Failures are shown loudly; operator and admin can retry FAILED jobs.
 */
export function JobStatus({ jobId, user, onDone, compact = false }: JobStatusProps) {
  const [job, setJob] = useState<JobInfo | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  const doneRef = useRef<string | null>(null);
  const onDoneRef = useRef(onDone);
  onDoneRef.current = onDone;

  useEffect(() => {
    doneRef.current = null;
    setJob(null);
    setError(null);
    setUnavailable(false);
  }, [jobId]);

  useEffect(() => {
    if (!jobId) {
      return;
    }
    let alive = true;
    let timer: number | undefined;
    let polls = 0;

    const poll = async () => {
      polls += 1;
      try {
        const payload = await api<unknown>(`/api/v1/jobs/${encodeURIComponent(jobId)}`);
        if (!alive) {
          return;
        }
        const next = normalizeJob(payload);
        setJob(next);
        setUnavailable(false);
        setError(null);
        if (isTerminalJob(next)) {
          if (doneRef.current !== jobId) {
            doneRef.current = jobId;
            onDoneRef.current?.(next);
          }
          return;
        }
      } catch (err) {
        if (!alive) {
          return;
        }
        const status = (err as { status?: number } | null)?.status;
        if (status === 404) {
          // The job record or the status endpoint is not available yet.
          setUnavailable(true);
          setError(null);
          return;
        }
        setError(errorText(err));
      }
      if (alive && polls < MAX_POLLS) {
        timer = window.setTimeout(() => {
          void poll();
        }, POLL_MS);
      }
    };

    void poll();
    return () => {
      alive = false;
      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
  }, [jobId, reloadKey]);

  const retry = useCallback(async () => {
    if (!jobId) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await post(`/api/v1/jobs/${encodeURIComponent(jobId)}/retry`);
      doneRef.current = null;
      setJob(null);
      setReloadKey((value) => value + 1);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }, [jobId]);

  if (!jobId) {
    return null;
  }

  const status = String(job?.status || "").toUpperCase();
  const failed = status === "FAILED" || status === "CANCELLED";
  const stateClass = status === "DONE" ? "state-ok" : failed ? "state-error" : "state-warn";

  if (unavailable) {
    return (
      <div className="state state-loading" role="status" aria-live="polite">
        Job <span className="mono">{jobId}</span> queued. Detailed job status is not available yet.
      </div>
    );
  }

  return (
    <div className={`state ${stateClass}`} role={failed ? "alert" : "status"} aria-live="polite">
      <div className="stack">
        <div className="row-between">
          <span>
            {compact ? "Job" : "Worker job"} <span className="mono">{jobId}</span>
            {job?.kind ? ` · ${String(job.kind)}` : ""}
          </span>
          <Badge tone={jobTone(status)}>{status || "QUEUED"}</Badge>
        </div>
        {job ? (
          <div className="small">
            {job.attempts !== undefined ? `Attempts: ${String(job.attempts)} · ` : ""}
            {job.finished_at
              ? `Finished ${formatTime(job.finished_at)}`
              : job.started_at
                ? `Started ${formatTime(job.started_at)}`
                : "Waiting for a worker"}
          </div>
        ) : (
          <div className="small">Checking job status…</div>
        )}
        {job?.error ? <div className="small">Error: {String(job.error)}</div> : null}
        {error ? <div className="small">Status check failed: {error}</div> : null}
        {status === "FAILED" && canRun(user.role) ? (
          <div>
            <button type="button" className="btn btn-small" disabled={busy} onClick={() => void retry()}>
              {busy ? "Retrying…" : "Retry failed job"}
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
}
