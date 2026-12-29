import { useMemo } from "react";
import { api, errorText } from "../api";
import { useDebouncedValue, useFetch } from "../hooks";
import { countBy, formatTime } from "../lib/lifecycle";
import type { Doc, Paged } from "../types";
import { Badge, Empty, ErrorBox, Loading } from "../components/ui";

function coverageTone(state: string): string {
  if (state === "covered") return "ok";
  if (state === "blocked") return "bad";
  if (state === "skipped" || state === "untested") return "warn";
  return "info";
}

export function CoverageView({ engagementId, tick }: { engagementId: string; tick: number }) {
  const refresh = useDebouncedValue(tick, 700);
  const { data, loading, error, reload } = useFetch<Paged<Doc>>(
    () =>
      api<Paged<Doc>>(
        `/api/v1/engagements/${encodeURIComponent(engagementId)}/coverage`,
      ),
    [engagementId],
    refresh,
  );

  const items = useMemo(
    () => (Array.isArray(data?.items) ? data?.items ?? [] : []),
    [data],
  );
  const counts = useMemo(
    () => countBy(items as unknown as Record<string, unknown>[], "state"),
    [items],
  );

  if (!engagementId) {
    return (
      <section>
        <div className="page-head">
          <div>
            <h1>Coverage</h1>
            <p className="muted">Choose an engagement to see which assets and directions were tested.</p>
          </div>
        </div>
        <Empty>
          <p>No engagement is selected. Use the engagement picker in the top bar.</p>
        </Empty>
      </section>
    );
  }
  if (loading && !data) {
    return <Loading label="Loading coverage…" />;
  }
  if (error) {
    return <ErrorBox message={errorText(error)} onRetry={reload} />;
  }

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Coverage</h1>
          <p className="muted">
            The coverage ledger explains why each in-scope asset is untested, attempted, covered,
            blocked, or skipped. Blocked and skipped entries require a note.
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh
        </button>
      </div>

      <div className="card-grid">
        {["covered", "attempted", "blocked", "skipped", "untested"].map((state) => (
          <div className="card metric" key={state}>
            <div className="metric-label">{state}</div>
            <div className="metric-value">{counts[state] || 0}</div>
            <div className="metric-sub">coverage entries</div>
          </div>
        ))}
      </div>

      <div className="card">
        <h2>Coverage ledger</h2>
        {items.length === 0 ? (
          <Empty>
            No coverage entries recorded for this engagement yet. A completed run records
            source_review and passive_http directions.
          </Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Asset</th>
                <th>Direction</th>
                <th>State</th>
                <th>Note</th>
                <th>Evidence refs</th>
                <th>Updated</th>
              </tr>
            </thead>
            <tbody>
              {items.map((entry) => {
                const refs = Array.isArray(entry.evidence_refs) ? entry.evidence_refs : [];
                const history = Array.isArray(entry.history) ? entry.history : [];
                return (
                  <tr key={`${String(entry.asset)}:${String(entry.direction)}`}>
                    <td className="mono small">{String(entry.asset || "—")}</td>
                    <td>{String(entry.direction || "—")}</td>
                    <td>
                      <Badge tone={coverageTone(String(entry.state || ""))}>
                        {String(entry.state || "UNKNOWN")}
                      </Badge>
                    </td>
                    <td className="small">
                      {String(entry.note || "—")}
                      {history.length > 0 ? (
                        <details>
                          <summary>{history.length} history entries</summary>
                          <ul className="plain-list small">
                            {history.map((item, index) => {
                              const step = item as Record<string, unknown>;
                              return (
                                <li key={index}>
                                  {String(step.from ?? "—")} → {String(step.to ?? "—")} by{" "}
                                  {String(step.actor ?? "—")} at {formatTime(step.at)}
                                  {step.note ? ` — ${String(step.note)}` : ""}
                                </li>
                              );
                            })}
                          </ul>
                        </details>
                      ) : null}
                    </td>
                    <td className="small">
                      {refs.length === 0 ? (
                        "—"
                      ) : (
                        <details>
                          <summary>{refs.length} refs</summary>
                          <ul className="mono-list small">
                            {refs.map((ref) => (
                              <li key={String(ref)}>{String(ref)}</li>
                            ))}
                          </ul>
                        </details>
                      )}
                    </td>
                    <td className="small">{formatTime(entry.updated_at || entry.created_at || entry.at)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
