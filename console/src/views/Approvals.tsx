import { useMemo, useState, type FormEvent } from "react";
import { api, errorText, post } from "../api";
import { useDebouncedValue, useFetch } from "../hooks";
import { canApprove, formatTime, shortId } from "../lib/lifecycle";
import type { Doc, Paged, User } from "../types";
import { Badge, Empty, ErrorBox, Loading } from "../components/ui";
import { JobStatus } from "../components/JobStatus";

interface ApprovalsViewProps {
  user: User;
  engagementId: string;
  tick: number;
}

const OUTCOME_OPTIONS = ["", "pending_approval", "denied", "executed", "error"];

function outcomeTone(outcome: string): string {
  if (outcome === "executed") return "ok";
  if (outcome === "pending_approval") return "warn";
  if (outcome === "denied" || outcome === "error") return "bad";
  return "neutral";
}

export function ApprovalsView({ user, engagementId, tick }: ApprovalsViewProps) {
  const refresh = useDebouncedValue(tick, 700);
  const [statusFilter, setStatusFilter] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [strength, setStrength] = useState<Record<string, string>>({});
  const [ttl, setTtl] = useState<Record<string, string>>({});
  const [activeJobId, setActiveJobId] = useState<string | null>(null);

  const actionsQuery = useMemo(() => {
    const params = new URLSearchParams();
    if (engagementId) params.set("engagement_id", engagementId);
    if (statusFilter) params.set("status", statusFilter);
    return params.toString();
  }, [engagementId, statusFilter]);

  const approvalsQuery = useMemo(() => {
    const params = new URLSearchParams();
    if (engagementId) params.set("engagement_id", engagementId);
    return params.toString();
  }, [engagementId]);

  const actionsFetch = useFetch<Paged<Doc>>(
    () => api<Paged<Doc>>(`/api/v1/actions?${actionsQuery}`),
    [actionsQuery],
    refresh,
  );
  const approvalsFetch = useFetch<Paged<Doc>>(
    () => api<Paged<Doc>>(`/api/v1/approvals?${approvalsQuery}`),
    [approvalsQuery],
    refresh,
  );

  async function approve(event: FormEvent<HTMLFormElement>, actionId: string) {
    event.preventDefault();
    const chosenStrength = strength[actionId] || "standard";
    const chosenTtl = Number(ttl[actionId] || "900");
    if (!Number.isFinite(chosenTtl) || chosenTtl < 1 || chosenTtl > 3600) {
      setActionError("TTL must be between 1 and 3600 seconds.");
      return;
    }
    setBusyId(actionId);
    setMessage(null);
    setActionError(null);
    try {
      const result = await post<Doc>(`/api/v1/actions/${encodeURIComponent(actionId)}/approve`, {
        strength: chosenStrength,
        ttl_seconds: Math.round(chosenTtl),
      });
      setActiveJobId(result.job_id ? String(result.job_id) : null);
      setMessage(
        `Approval job ${String(result.job_id || "?")} queued. The worker signs it with the operator key; ` +
          "the control plane never holds the signing key.",
      );
      window.setTimeout(() => {
        actionsFetch.reload();
        approvalsFetch.reload();
      }, 900);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusyId(null);
    }
  }

  const actions = Array.isArray(actionsFetch.data?.items) ? actionsFetch.data?.items ?? [] : [];
  const approvals = Array.isArray(approvalsFetch.data?.items)
    ? approvalsFetch.data?.items ?? []
    : [];
  const canUserApprove = canApprove(user.role);

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Approvals and actions</h1>
          <p className="muted">
            R2 and R3 actions wait for a signed approval bound to the exact action hash. Approvals are
            single-use and expire.
          </p>
        </div>
        <button
          type="button"
          className="btn"
          onClick={() => {
            actionsFetch.reload();
            approvalsFetch.reload();
          }}
        >
          Refresh
        </button>
      </div>

      {message ? (
        <div className="state state-ok" role="status">
          {message}
        </div>
      ) : null}
      {actionError ? <ErrorBox message={actionError} /> : null}
      <JobStatus
        jobId={activeJobId}
        user={user}
        onDone={() => {
          actionsFetch.reload();
          approvalsFetch.reload();
        }}
      />

      <div className="card filter-bar">
        <label>
          <span>Action outcome</span>
          <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            {OUTCOME_OPTIONS.map((value) => (
              <option key={value || "all"} value={value}>
                {value || "All outcomes"}
              </option>
            ))}
          </select>
        </label>
        <p className="muted small filter-note">
          {canUserApprove
            ? "Approving queues a worker job. You can approve only actions that are pending approval."
            : "Your role can read actions and approvals but cannot approve them. Approver or admin role is required."}
        </p>
      </div>

      <div className="card">
        <h2>Stored actions</h2>
        {actionsFetch.loading && !actionsFetch.data ? (
          <Loading label="Loading actions…" />
        ) : actionsFetch.error ? (
          <ErrorBox message={errorText(actionsFetch.error)} onRetry={actionsFetch.reload} />
        ) : actions.length === 0 ? (
          <Empty>No actions recorded for this selection.</Empty>
        ) : (
          <div className="stack">
            {actions.map((action) => {
              const id = String(action.id || "");
              const outcome = String(action.outcome || "unknown");
              const pending = outcome === "pending_approval";
              return (
                <div className="sub-card" key={id}>
                  <div className="row-between">
                    <div>
                      <strong>{String(action.tool || "tool")}</strong>{" "}
                      <span className="mono small">{shortId(id, 28)}</span>
                    </div>
                    <Badge tone={outcomeTone(outcome)}>{outcome}</Badge>
                  </div>
                  <div className="muted small">
                    Actor {String(action.actor || "—")} · created {formatTime(action.created_at)} ·
                    engagement {String(action.engagement_id || "—")}
                  </div>
                  <details>
                    <summary>Parameters</summary>
                    <pre className="json-block">{JSON.stringify(action.parameters ?? {}, null, 2)}</pre>
                  </details>
                  {action.error ? (
                    <div className="state state-warn">Error: {String(action.error)}</div>
                  ) : null}
                  {action.evidence_id ? (
                    <div className="muted small mono">Evidence {String(action.evidence_id)}</div>
                  ) : null}
                  {pending && canUserApprove ? (
                    <form className="inline-form" onSubmit={(event) => approve(event, id)}>
                      <label>
                        <span>Strength</span>
                        <select
                          value={strength[id] || "standard"}
                          onChange={(event) =>
                            setStrength((prev) => ({ ...prev, [id]: event.target.value }))
                          }
                        >
                          <option value="standard">standard (R2)</option>
                          <option value="strong">strong (R3 required)</option>
                        </select>
                      </label>
                      <label>
                        <span>TTL seconds</span>
                        <input
                          type="number"
                          min={1}
                          max={3600}
                          value={ttl[id] || "900"}
                          onChange={(event) =>
                            setTtl((prev) => ({ ...prev, [id]: event.target.value }))
                          }
                        />
                      </label>
                      <button type="submit" className="btn btn-primary" disabled={busyId === id}>
                        {busyId === id ? "Queueing…" : "Approve (queue job)"}
                      </button>
                    </form>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="card">
        <h2>Signed approvals</h2>
        {approvalsFetch.loading && !approvalsFetch.data ? (
          <Loading label="Loading approvals…" />
        ) : approvalsFetch.error ? (
          <ErrorBox message={errorText(approvalsFetch.error)} onRetry={approvalsFetch.reload} />
        ) : approvals.length === 0 ? (
          <Empty>No approvals stored for this selection.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Approval</th>
                <th>Approved by</th>
                <th>Strength</th>
                <th>Expires</th>
                <th>Consumed</th>
                <th>Action hash</th>
              </tr>
            </thead>
            <tbody>
              {approvals.map((approval) => (
                <tr key={String(approval.approval_id)}>
                  <td className="mono small">{shortId(approval.approval_id, 24)}</td>
                  <td>{String(approval.approved_by || "—")}</td>
                  <td>
                    <Badge tone={approval.strength === "strong" ? "ok" : "warn"}>
                      {String(approval.strength || "standard")}
                    </Badge>
                  </td>
                  <td className="small">{formatTime(approval.expires_at)}</td>
                  <td className="small">
                    {approval.consumed_at ? formatTime(approval.consumed_at) : "unused"}
                  </td>
                  <td className="mono small">{shortId(approval.action_hash, 26)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
