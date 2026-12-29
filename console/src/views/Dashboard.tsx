import { useMemo } from "react";
import { api, errorText } from "../api";
import { useDebouncedValue, useFetch } from "../hooks";
import { formatTime, countBy, isConfirmedStatus, shortId, SEVERITIES } from "../lib/lifecycle";
import type { Doc, StreamEvent, User } from "../types";
import type { StreamStatus } from "../sse";
import { Badge, Empty, ErrorBox, Loading } from "../components/ui";

interface DashboardProps {
  user: User;
  engagementId: string;
  engagements: Doc[];
  tick: number;
  events: StreamEvent[];
  sseStatus: StreamStatus;
}

interface DashboardData {
  detail: Doc | null;
  findings: Doc[];
  totalFindings: number;
}

export function Dashboard({ user, engagementId, engagements, tick, events, sseStatus }: DashboardProps) {
  const refresh = useDebouncedValue(tick, 700);
  const { data, loading, error, reload } = useFetch<DashboardData>(
    async () => {
      if (!engagementId) {
        return { detail: null, findings: [], totalFindings: 0 };
      }
      const [detail, findings] = await Promise.all([
        api<Doc>(`/api/v1/engagements/${encodeURIComponent(engagementId)}`),
        api<Doc>(`/api/v1/findings?engagement_id=${encodeURIComponent(engagementId)}&limit=200`),
      ]);
      return {
        detail,
        findings: Array.isArray(findings.items) ? findings.items : [],
        totalFindings: Number(findings.total || 0),
      };
    },
    [engagementId],
    refresh,
  );

  const findings: Doc[] = data?.findings || [];
  const runs: Doc[] = Array.isArray(data?.detail?.runs) ? data.detail.runs : [];
  const remediationCount = Array.isArray(data?.detail?.remediations)
    ? data.detail.remediations.length
    : 0;
  const confirmed = findings.filter((f) => isConfirmedStatus(String(f.status || ""))).length;
  const severityCounts = useMemo(() => countBy(findings, "severity"), [findings]);
  const statusCounts = useMemo(() => countBy(findings, "status"), [findings]);
  const engagement = data?.detail?.engagement || null;
  const sortedRuns = useMemo(
    () =>
      [...runs].sort((a, b) =>
        String(b.started_at || "").localeCompare(String(a.started_at || "")),
      ),
    [runs],
  );
  const recentEvents = useMemo(
    () =>
      [...events]
        .sort((a, b) => Number(b.data?.seq || 0) - Number(a.data?.seq || 0))
        .slice(0, 40),
    [events],
  );

  if (loading && !data) {
    return <Loading label="Loading dashboard…" />;
  }
  if (error) {
    return <ErrorBox message={errorText(error)} onRetry={reload} />;
  }

  if (!engagementId) {
    return (
      <section>
        <div className="page-head">
          <div>
            <h1>Dashboard</h1>
            <p className="muted">Select an engagement, or enqueue a run through the REST API.</p>
          </div>
        </div>
        <Empty>
          <p>
            No engagement is selected. {engagements.length} engagement
            {engagements.length === 1 ? " is" : "s are"} available in the picker above.
          </p>
          <p className="muted">
            Runs are created with <code>POST /api/v1/runs</code> and a signed RoE. The worker
            executes the scan and streams events here.
          </p>
        </Empty>
      </section>
    );
  }

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Dashboard</h1>
          <p className="muted">
            Engagement <strong>{String(engagement?.name || engagementId)}</strong> · signed in as{" "}
            {user.username} ({user.role})
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh
        </button>
      </div>

      <div className="card-grid">
        <div className="card metric">
          <div className="metric-label">Findings</div>
          <div className="metric-value">{data?.totalFindings ?? findings.length}</div>
          <div className="metric-sub">{confirmed} confirmed (validated or later)</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Runs</div>
          <div className="metric-value">{runs.length}</div>
          <div className="metric-sub">Stored run records</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Remediations</div>
          <div className="metric-value">{remediationCount}</div>
          <div className="metric-sub">Draft fixes and retests</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Live stream</div>
          <div className="metric-value metric-small">{sseStatus}</div>
          <div className="metric-sub">{events.length} events buffered</div>
        </div>
      </div>

      <div className="two-col">
        <div className="card">
          <h2>Findings by severity</h2>
          {findings.length === 0 ? (
            <Empty>No findings for this engagement yet.</Empty>
          ) : (
            <div className="bars">
              {SEVERITIES.map((severity) => {
                const count = severityCounts[severity] || 0;
                const max = Math.max(1, ...Object.values(severityCounts));
                return (
                  <div className="bar-row" key={severity}>
                    <span className={`bar-label sev-${severity}`}>{severity}</span>
                    <span className="bar-track">
                      <span className={`bar-fill sev-${severity}`} style={{ width: `${(count / max) * 100}%` }} />
                    </span>
                    <span className="bar-value">{count}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
        <div className="card">
          <h2>Findings by status</h2>
          {findings.length === 0 ? (
            <Empty>No findings yet.</Empty>
          ) : (
            <div className="status-list">
              {Object.entries(statusCounts)
                .sort((a, b) => b[1] - a[1])
                .map(([status, count]) => (
                  <div className="status-row" key={status}>
                    <Badge tone={status}>{status}</Badge>
                    <span className="status-count">{count}</span>
                  </div>
                ))}
            </div>
          )}
        </div>
      </div>

      <div className="two-col">
        <div className="card">
          <h2>Recent runs</h2>
          {sortedRuns.length === 0 ? (
            <Empty>No runs recorded for this engagement.</Empty>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Status</th>
                  <th>Exit</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {sortedRuns.slice(0, 8).map((run) => (
                  <tr key={String(run.run_id)}>
                    <td>
                      <a href={`#/runs/${encodeURIComponent(String(run.run_id))}`} title={String(run.run_id)}>
                        {shortId(run.run_id, 26)}
                      </a>
                    </td>
                    <td>
                      <Badge tone={String(run.status || "unknown")}>{String(run.status || "UNKNOWN")}</Badge>
                    </td>
                    <td>{run.exit_code === undefined ? "—" : String(run.exit_code)}</td>
                    <td>{formatTime(run.started_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card">
          <h2>
            Live events <span className={`stream-pill stream-${sseStatus}`}>{sseStatus}</span>
          </h2>
          {recentEvents.length === 0 ? (
            <Empty>No events yet. New events will appear here as the worker runs.</Empty>
          ) : (
            <ul className="event-list" aria-label="Recent events">
              {recentEvents.map((event, index) => (
                <li key={`${event.data?.event_id || event.data?.seq || index}-${index}`}>
                  <Badge tone={event.type}>{event.type}</Badge>
                  <span className="event-time">{formatTime(event.data?.occurred_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
