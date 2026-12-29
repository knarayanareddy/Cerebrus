import { useMemo, useState } from "react";
import { api, errorText } from "../api";
import { useDebouncedValue, useFetch } from "../hooks";
import { formatTime, shortId } from "../lib/lifecycle";
import type { Doc, Paged } from "../types";
import { Badge, Empty, ErrorBox, JsonBlock, Loading } from "../components/ui";

function statusTone(status: string): string {
  const key = status.toUpperCase();
  if (key === "VERIFIED" || key === "PUBLISHED" || key === "FIXED") return "ok";
  if (key === "REJECTED" || key === "FAILED") return "bad";
  return "warn";
}

function list(value: unknown): string[] {
  return Array.isArray(value) ? value.map((item) => String(item)) : [];
}

function VerificationBlock({ verification }: { verification: unknown }) {
  if (!verification || typeof verification !== "object") {
    return <span className="muted">No verification record.</span>;
  }
  const entries = Object.entries(verification as Record<string, unknown>);
  if (entries.length === 0) {
    return <span className="muted">No checks recorded.</span>;
  }
  return (
    <dl className="fields">
      {entries.map(([key, value]) => (
        <div className="field" key={key}>
          <dt>{key}</dt>
          <dd>
            {value === null || value === undefined ? (
              <span className="muted">not run</span>
            ) : typeof value === "boolean" ? (
              <Badge tone={value ? "ok" : "bad"}>{value ? "pass" : "fail"}</Badge>
            ) : key === "regressed_rules" && list(value).length === 0 ? (
              <span className="muted">none</span>
            ) : typeof value === "object" ? (
              <JsonBlock value={value} />
            ) : (
              String(value)
            )}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function RemediationDetail({ rem }: { rem: Doc }) {
  const pr = rem.pr && typeof rem.pr === "object" ? (rem.pr as Doc) : null;
  const verification = rem.verification;
  const checks =
    verification && typeof verification === "object" && "checks" in (verification as Doc)
      ? (verification as Doc).checks
      : verification;
  const evidenceRefs = list(rem.evidence_refs);
  return (
    <div className="sub-card remediation-detail">
      <div className="row-between">
        <div>
          <strong className="mono">{String(rem.remediation_id || "—")}</strong>
          <div className="muted small">
            finding{" "}
            <a href={`#/findings/${encodeURIComponent(String(rem.finding_id || ""))}`}>
              {String(rem.finding_id || "—")}
            </a>{" "}
            · {String(rem.rule_id || "—")} · {String(rem.source_file || "—")}
          </div>
        </div>
        <Badge tone={statusTone(String(rem.status || ""))}>{String(rem.status || "UNKNOWN")}</Badge>
      </div>

      {rem.reason ? (
        <div className="state state-warn">Reason: {String(rem.reason)}</div>
      ) : null}
      {rem.publish_error ? (
        <div className="state state-warn">Publish error: {String(rem.publish_error)}</div>
      ) : null}

      <div className="two-col">
        <div>
          <h3>Root cause</h3>
          <p>{String(rem.root_cause || "—")}</p>
          <h3>Assumptions</h3>
          {list(rem.assumptions).length === 0 ? (
            <p className="muted">None recorded.</p>
          ) : (
            <ul className="plain-list">
              {list(rem.assumptions).map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          )}
          <h3>Behavior changes</h3>
          {list(rem.behavior_changes).length === 0 ? (
            <p className="muted">None recorded.</p>
          ) : (
            <ul className="plain-list">
              {list(rem.behavior_changes).map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          )}
        </div>
        <div>
          <h3>Tests added</h3>
          {list(rem.tests_added).length === 0 ? (
            <p className="muted">None recorded.</p>
          ) : (
            <ul className="plain-list">
              {list(rem.tests_added).map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          )}
          <h3>Residual risk</h3>
          <p>{String(rem.residual_risk || "—")}</p>
          <h3>Files changed</h3>
          {list(rem.files_changed).length === 0 ? (
            <p className="muted">None.</p>
          ) : (
            <ul className="mono-list small">
              {list(rem.files_changed).map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          )}
          <h3>Evidence</h3>
          {evidenceRefs.length === 0 ? (
            <p className="muted">None.</p>
          ) : (
            <ul className="mono-list small">
              {evidenceRefs.map((item) => (
                <li key={item}>{item}</li>
              ))}
            </ul>
          )}
        </div>
      </div>

      <h3>Verification</h3>
      <VerificationBlock verification={checks} />

      <h3>Patch</h3>
      {rem.diff ? (
        <pre className="diff-block" aria-label="Unified patch diff">
          {String(rem.diff)}
        </pre>
      ) : (
        <p className="muted">No patch was produced.</p>
      )}

      {pr ? (
        <>
          <h3>Draft pull request</h3>
          <dl className="fields">
            <div className="field">
              <dt>Provider</dt>
              <dd>{String(pr.provider || "—")}</dd>
            </div>
            <div className="field">
              <dt>Draft</dt>
              <dd>
                <Badge tone={pr.draft ? "ok" : "bad"}>{String(pr.draft)}</Badge>
              </dd>
            </div>
            <div className="field">
              <dt>Merged</dt>
              <dd>
                <Badge tone={pr.merged ? "bad" : "ok"}>
                  {pr.merged ? "true (must never happen)" : "false"}
                </Badge>
              </dd>
            </div>
            <div className="field">
              <dt>Branch</dt>
              <dd className="mono small">{String(pr.branch || "—")}</dd>
            </div>
            <div className="field">
              <dt>Base</dt>
              <dd className="mono small">{String(pr.base_branch || "—")}</dd>
            </div>
            <div className="field">
              <dt>Commit</dt>
              <dd className="mono small">{String(pr.commit || "—")}</dd>
            </div>
            {pr.url ? (
              <div className="field">
                <dt>URL</dt>
                <dd className="mono small">{String(pr.url)}</dd>
              </div>
            ) : null}
            {pr.pr_body_path ? (
              <div className="field">
                <dt>PR body</dt>
                <dd className="mono small">{String(pr.pr_body_path)}</dd>
              </div>
            ) : null}
          </dl>
          <p className="muted small">
            AEGIS never merges, deploys, or changes review status. A human owns review and merge.
          </p>
        </>
      ) : null}

      <div className="muted small">
        Created {formatTime(rem.created_at)} · updated {formatTime(rem.updated_at)} · patch{" "}
        <span className="mono">{shortId(rem.patch_sha256, 22)}</span>
      </div>
    </div>
  );
}

export function RemediationsView({
  engagementId,
  tick,
}: {
  engagementId: string;
  tick: number;
}) {
  const refresh = useDebouncedValue(tick, 700);
  const [selected, setSelected] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState("");

  const { data, loading, error, reload } = useFetch<Paged<Doc>>(
    () => {
      const params = new URLSearchParams();
      if (engagementId) params.set("engagement_id", engagementId);
      return api<Paged<Doc>>(`/api/v1/remediations?${params.toString()}`);
    },
    [engagementId],
    refresh,
  );

  const items = useMemo(() => {
    const rows = Array.isArray(data?.items) ? data?.items ?? [] : [];
    return statusFilter
      ? rows.filter((row) => String(row.status || "") === statusFilter)
      : rows;
  }, [data, statusFilter]);

  const selectedRecord = useMemo(
    () => items.find((row) => String(row.remediation_id) === selected) || null,
    [items, selected],
  );

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Remediations</h1>
          <p className="muted">
            Constrained patches, verification results, and draft pull request records. Drafts only:
            nothing is merged or deployed by AEGIS.
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh
        </button>
      </div>

      <div className="card filter-bar">
        <label>
          <span>Status</span>
          <select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="">All statuses</option>
            <option value="VERIFIED">VERIFIED</option>
            <option value="PUBLISHED">PUBLISHED</option>
            <option value="REJECTED">REJECTED</option>
            <option value="FAILED">FAILED</option>
            <option value="DRAFT">DRAFT</option>
          </select>
        </label>
        <p className="muted small filter-note">
          Remediation runs from a VALIDATED finding. Fixed needs a clean retest with fresh evidence.
        </p>
      </div>

      {loading && !data ? (
        <Loading label="Loading remediations…" />
      ) : error ? (
        <ErrorBox message={errorText(error)} onRetry={reload} />
      ) : items.length === 0 ? (
        <Empty>
          <p>No remediation records match this selection.</p>
          <p className="muted">
            Open a VALIDATED finding and queue remediation to see patch and verification records
            here.
          </p>
        </Empty>
      ) : (
        <div className="two-col">
          <div className="card">
            <h2>Records</h2>
            <table className="table table-compact">
              <thead>
                <tr>
                  <th>Remediation</th>
                  <th>Finding</th>
                  <th>Rule</th>
                  <th>Status</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {items.map((rem) => {
                  const id = String(rem.remediation_id || "");
                  return (
                    <tr
                      key={id}
                      className={selected === id ? "row-selected" : undefined}
                      onClick={() => setSelected(id)}
                    >
                      <td>
                        <button
                          type="button"
                          className="link-button mono small"
                          onClick={() => setSelected(id)}
                          aria-pressed={selected === id}
                        >
                          {shortId(id, 22)}
                        </button>
                      </td>
                      <td className="mono small">{shortId(rem.finding_id, 20)}</td>
                      <td className="small">{String(rem.rule_id || "—")}</td>
                      <td>
                        <Badge tone={statusTone(String(rem.status || ""))}>
                          {String(rem.status || "UNKNOWN")}
                        </Badge>
                      </td>
                      <td className="small">{formatTime(rem.created_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="card">
            <h2>Detail</h2>
            {selectedRecord ? (
              <RemediationDetail rem={selectedRecord} />
            ) : (
              <Empty>Select a remediation record to see the patch, checks, and draft PR data.</Empty>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
