import { useState, type FormEvent } from "react";
import { api, errorText, post } from "../api";
import { useDebouncedValue, useFetch } from "../hooks";
import { canRun, formatTime, shortId } from "../lib/lifecycle";
import type { Doc, Paged, User } from "../types";
import { Badge, Empty, ErrorBox, Field, JsonBlock, Loading } from "../components/ui";
import { JobStatus } from "../components/JobStatus";

const FINISHED_RUN_STATUSES = ["COMPLETED", "CANCELLED", "FAILED", "DENIED"];

function statusTone(status: string): string {
  const key = status.toLowerCase();
  if (key === "completed" || key === "executed" || key === "clean") return "ok";
  if (key === "failed" || key === "denied" || key === "cancelled") return "bad";
  if (key === "running" || key === "paused" || key === "pending_approval") return "warn";
  return "neutral";
}

function countSummary(counts: unknown): string {
  if (!counts || typeof counts !== "object") {
    return "—";
  }
  const entries = Object.entries(counts as Record<string, unknown>)
    .map(([key, value]) => [key, Number(value)] as const)
    .filter(([, value]) => Number.isFinite(value) && value > 0);
  if (entries.length === 0) {
    return "0";
  }
  return entries.map(([key, value]) => `${key}: ${value}`).join(", ");
}

interface RunsViewProps {
  user: User;
  engagementId: string;
  tick: number;
  runId?: string;
}

export function RunsView({ user, engagementId, tick, runId }: RunsViewProps) {
  if (runId) {
    return <RunDetail user={user} engagementId={engagementId} tick={tick} runId={runId} />;
  }
  return <RunList user={user} engagementId={engagementId} tick={tick} />;
}

const FAIL_ON_OPTIONS = ["critical", "high", "medium", "low", "info"];

function RunList({
  user,
  engagementId,
  tick,
}: {
  user: User;
  engagementId: string;
  tick: number;
}) {
  const refresh = useDebouncedValue(tick, 700);
  const [showNewRun, setShowNewRun] = useState(false);
  const [roeText, setRoeText] = useState("");
  const [sourceAsset, setSourceAsset] = useState("");
  const [sourceRoot, setSourceRoot] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [failOn, setFailOn] = useState("high");
  const [encryptEvidence, setEncryptEvidence] = useState(false);
  const [runMessage, setRunMessage] = useState<string | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [runJobId, setRunJobId] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const { data, loading, error, reload } = useFetch<Paged<Doc>>(
    () => {
      const params = new URLSearchParams({ limit: "200" });
      if (engagementId) {
        params.set("engagement_id", engagementId);
      }
      return api<Paged<Doc>>(`/api/v1/runs?${params.toString()}`);
    },
    [engagementId],
    refresh,
  );

  async function submitRun(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setRunError(null);
    setRunMessage(null);
    setRunJobId(null);
    let roe: unknown;
    try {
      roe = JSON.parse(roeText);
    } catch (err) {
      setRunError(
        `RoE must be valid JSON: ${err instanceof Error ? err.message : String(err)}`,
      );
      return;
    }
    if (!roe || typeof roe !== "object" || Array.isArray(roe)) {
      setRunError("RoE must be a JSON object: the approved Rules of Engagement document.");
      return;
    }
    if (Boolean(sourceAsset.trim()) !== Boolean(sourceRoot.trim())) {
      setRunError("source asset and source root must be provided together.");
      return;
    }
    const body: Record<string, unknown> = {
      roe,
      fail_on: failOn,
      encrypt_evidence: encryptEvidence,
    };
    if (sourceAsset.trim()) body.source_asset = sourceAsset.trim();
    if (sourceRoot.trim()) body.source_root = sourceRoot.trim();
    if (targetUrl.trim()) body.target_url = targetUrl.trim();
    setSubmitting(true);
    try {
      const result = await post<Doc>("/api/v1/runs", body);
      setRunJobId(result.job_id ? String(result.job_id) : null);
      setRunMessage(
        `Run ${String(result.run_id || "?")} queued as job ${String(result.job_id || "?")}. ` +
          "The worker verifies the signed RoE and enforces policy before any tool runs.",
      );
      setShowNewRun(false);
      setRoeText("");
      setSourceAsset("");
      setSourceRoot("");
      setTargetUrl("");
      setEncryptEvidence(false);
      window.setTimeout(reload, 900);
    } catch (err) {
      setRunError(errorText(err));
    } finally {
      setSubmitting(false);
    }
  }

  if (loading && !data) {
    return <Loading label="Loading runs…" />;
  }
  if (error) {
    return <ErrorBox message={errorText(error)} onRetry={reload} />;
  }
  const runs = Array.isArray(data?.items) ? data?.items ?? [] : [];

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Runs</h1>
          <p className="muted">
            Run manifests stored by the worker. Open a run to see coverage, denials, and findings.
          </p>
        </div>
        <div className="actions-row">
          {canRun(user.role) ? (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setShowNewRun((value) => !value)}
              aria-expanded={showNewRun}
            >
              {showNewRun ? "Close form" : "New run"}
            </button>
          ) : null}
          <button type="button" className="btn" onClick={reload}>
            Refresh
          </button>
        </div>
      </div>

      {runMessage ? (
        <div className="state state-ok" role="status">
          {runMessage}
        </div>
      ) : null}
      {runError ? <ErrorBox message={runError} /> : null}
      <JobStatus jobId={runJobId} user={user} onDone={() => reload()} />

      {showNewRun && canRun(user.role) ? (
        <div className="card">
          <h2>Start a run</h2>
          <p className="muted small">
            Paste an approved RoE JSON (from <code>aegis scope init</code> then{" "}
            <code>aegis scope approve</code>). The worker verifies the signature and window, then the
            admission gate allows or denies each action. The signing key stays on the worker host and
            is never sent to the control plane.
          </p>
          <form className="form-stack" onSubmit={submitRun}>
            <label>
              <span>Approved RoE JSON</span>
              <textarea
                rows={10}
                value={roeText}
                onChange={(event) => setRoeText(event.target.value)}
                placeholder='{"engagement_id": "eng_lab", "status": "APPROVED", ...}'
                spellCheck={false}
                required
              />
            </label>
            <div className="two-col">
              <label>
                <span>Source asset (optional)</span>
                <input
                  value={sourceAsset}
                  onChange={(event) => setSourceAsset(event.target.value)}
                  placeholder="repo:local/vulnlab"
                />
              </label>
              <label>
                <span>Source root on the worker host (optional)</span>
                <input
                  value={sourceRoot}
                  onChange={(event) => setSourceRoot(event.target.value)}
                  placeholder="labs/vulnerable_app"
                />
              </label>
            </div>
            <div className="two-col">
              <label>
                <span>Target URL (optional, loopback lab only)</span>
                <input
                  value={targetUrl}
                  onChange={(event) => setTargetUrl(event.target.value)}
                  placeholder="http://127.0.0.1:8080/"
                />
              </label>
              <label>
                <span>Fail on severity</span>
                <select value={failOn} onChange={(event) => setFailOn(event.target.value)}>
                  {FAIL_ON_OPTIONS.map((severity) => (
                    <option key={severity} value={severity}>
                      {severity}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={encryptEvidence}
                onChange={(event) => setEncryptEvidence(event.target.checked)}
              />
              <span>Encrypt evidence at rest (ChaCha20-Poly1305, key derived from the operator key)</span>
            </label>
            <div className="actions-row">
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting ? "Queueing run…" : "Queue run"}
              </button>
              <button type="button" className="btn btn-ghost" onClick={() => setShowNewRun(false)}>
                Cancel
              </button>
            </div>
          </form>
        </div>
      ) : null}

      {!canRun(user.role) ? (
        <p className="muted small">Starting, pausing, resuming, or cancelling runs needs the operator or admin role.</p>
      ) : null}

      {runs.length === 0 ? (
        <Empty>
          <p>No runs {engagementId ? "for this engagement" : "yet"}.</p>
          <p className="muted">
            {canRun(user.role)
              ? "Use New run to enqueue one with an approved RoE. The worker claims the job and writes the run record here."
              : "An operator can enqueue a run with an approved RoE. The worker claims the job and writes the run record here."}
          </p>
        </Empty>
      ) : (
        <div className="card">
          <table className="table">
            <thead>
              <tr>
                <th>Run</th>
                <th>Status</th>
                <th>Exit</th>
                <th>Counts</th>
                <th>Started</th>
                <th>Finished</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((run) => (
                <tr key={String(run.run_id)}>
                  <td>
                    <a
                      href={`#/runs/${encodeURIComponent(String(run.run_id))}`}
                      title={String(run.run_id)}
                    >
                      {shortId(run.run_id, 26)}
                    </a>
                    <div className="muted small">{String(run.engagement_id || "")}</div>
                  </td>
                  <td>
                    <Badge tone={statusTone(String(run.status || "unknown"))}>
                      {String(run.status || "UNKNOWN")}
                    </Badge>
                  </td>
                  <td>{run.exit_code === undefined || run.exit_code === null ? "—" : String(run.exit_code)}</td>
                  <td className="small">{countSummary(run.counts)}</td>
                  <td className="small">{formatTime(run.started_at)}</td>
                  <td className="small">{formatTime(run.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function RunDetail({
  user,
  engagementId,
  tick,
  runId,
}: {
  user: User;
  engagementId: string;
  tick: number;
  runId: string;
}) {
  const refresh = useDebouncedValue(tick, 700);
  const [message, setMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [activeJobId, setActiveJobId] = useState<string | null>(null);

  const { data, loading, error, reload } = useFetch<{ run: Doc; findings: Doc[] }>(
    async () => {
      const result = await api<{ run: Doc }>(`/api/v1/runs/${encodeURIComponent(runId)}`);
      const eng = String(result.run.engagement_id || engagementId || "");
      const params = new URLSearchParams({ run_id: runId, limit: "200" });
      if (eng) {
        params.set("engagement_id", eng);
      }
      let findings: Doc[] = [];
      try {
        const page = await api<Paged<Doc>>(`/api/v1/findings?${params.toString()}`);
        findings = Array.isArray(page.items) ? page.items : [];
      } catch {
        findings = [];
      }
      return { run: result.run, findings };
    },
    [runId, engagementId],
    refresh,
  );

  async function control(action: "pause" | "resume" | "cancel") {
    setBusy(true);
    setMessage(null);
    setActionError(null);
    try {
      const result = await post<Doc>(`/api/v1/runs/${encodeURIComponent(runId)}/${action}`);
      const job = result.job_id ? ` Job ${result.job_id} queued.` : "";
      setActiveJobId(result.job_id ? String(result.job_id) : null);
      setMessage(`${action} requested.${job}`);
      window.setTimeout(reload, 900);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  if (loading && !data) {
    return <Loading label="Loading run…" />;
  }
  if (error) {
    return <ErrorBox message={errorText(error)} onRetry={reload} />;
  }
  const run = data?.run || {};
  const findings = data?.findings || [];
  const status = String(run.status || "UNKNOWN");
  const finished = FINISHED_RUN_STATUSES.includes(status);
  const coverage = run.coverage && typeof run.coverage === "object"
    ? (run.coverage as Record<string, Record<string, string>>)
    : {};
  const coverageRows = Object.entries(coverage).flatMap(([asset, directions]) =>
    Object.entries(directions || {}).map(([direction, state]) => ({ asset, direction, state })),
  );
  const denied = Array.isArray(run.denied_actions) ? run.denied_actions : [];
  const pending = Array.isArray(run.pending_approvals) ? run.pending_approvals : [];
  const incomplete = Array.isArray(run.incomplete_reasons) ? run.incomplete_reasons : [];
  const limitations = Array.isArray(run.limitations) ? run.limitations : [];
  const unaccounted = Array.isArray(run.coverage_unaccounted) ? run.coverage_unaccounted : [];

  return (
    <section>
      <div className="page-head">
        <div>
          <div className="crumb">
            <a href="#/runs">← All runs</a>
          </div>
          <h1>
            Run <span className="mono">{shortId(run.run_id || runId, 34)}</span>
          </h1>
          <p className="muted">
            Engagement {String(run.engagement_id || "—")} · started {formatTime(run.started_at)}
          </p>
        </div>
        <div className="actions-row">
          {canRun(user.role) && !finished ? (
            <>
              <button type="button" className="btn" disabled={busy} onClick={() => control("pause")}>
                Pause
              </button>
              <button type="button" className="btn" disabled={busy} onClick={() => control("resume")}>
                Resume
              </button>
              <button type="button" className="btn btn-danger" disabled={busy} onClick={() => control("cancel")}>
                Cancel
              </button>
            </>
          ) : null}
          <button type="button" className="btn" onClick={reload}>
            Refresh
          </button>
        </div>
      </div>

      {message ? (
        <div className="state state-ok" role="status">
          {message}
        </div>
      ) : null}
      {actionError ? <ErrorBox message={actionError} /> : null}
      <JobStatus jobId={activeJobId} user={user} onDone={() => reload()} />
      {!canRun(user.role) ? (
        <p className="muted small">Pause, resume, and cancel need the operator or admin role.</p>
      ) : null}

      <div className="card-grid">
        <div className="card metric">
          <div className="metric-label">Status</div>
          <div className="metric-value metric-small">
            <Badge tone={statusTone(status)}>{status}</Badge>
          </div>
          <div className="metric-sub">Exit code {run.exit_code === undefined ? "—" : String(run.exit_code)}</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Findings in this run</div>
          <div className="metric-value">{findings.length}</div>
          <div className="metric-sub">{countSummary(run.counts)}</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Denied actions</div>
          <div className="metric-value">{denied.length}</div>
          <div className="metric-sub">{pending.length} pending approvals</div>
        </div>
        <div className="card metric">
          <div className="metric-label">RoE revision</div>
          <div className="metric-value metric-small">{String(run.roe_revision ?? "—")}</div>
          <div className="metric-sub mono small">{shortId(run.roe_hash, 24)}</div>
        </div>
      </div>

      {incomplete.length > 0 ? (
        <div className="card card-warn">
          <h2>Incomplete reasons</h2>
          <ul className="plain-list">
            {incomplete.map((reason, index) => (
              <li key={index}>{String(reason)}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="two-col">
        <div className="card">
          <h2>Run details</h2>
          <dl className="fields">
            <Field label="Run id">
              <span className="mono">{String(run.run_id || runId)}</span>
            </Field>
            <Field label="Tenant">{String(run.tenant_id || "—")}</Field>
            <Field label="Started">{formatTime(run.started_at)}</Field>
            <Field label="Finished">{formatTime(run.finished_at)}</Field>
            <Field label="Expected coverage">
              {run.expected_coverage && Object.keys(run.expected_coverage).length > 0 ? (
                <JsonBlock value={run.expected_coverage} />
              ) : (
                "—"
              )}
            </Field>
            <Field label="Encryption">
              {String((run as Doc).encryption || "not requested (plaintext, owner-only files)")}
            </Field>
            <Field label="Versions">
              {run.versions ? <JsonBlock value={run.versions} /> : "—"}
            </Field>
            <Field label="Parameters">
              {run.parameters ? <JsonBlock value={run.parameters} /> : "—"}
            </Field>
          </dl>
        </div>

        <div className="card">
          <h2>Coverage ledger</h2>
          {coverageRows.length === 0 ? (
            <Empty>No coverage recorded.</Empty>
          ) : (
            <table className="table table-compact">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Direction</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {coverageRows.map((row) => (
                  <tr key={`${row.asset}:${row.direction}`}>
                    <td className="mono small">{row.asset}</td>
                    <td>{row.direction}</td>
                    <td>
                      <Badge tone={row.state === "covered" ? "ok" : row.state === "blocked" ? "bad" : "warn"}>
                        {row.state}
                      </Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {unaccounted.length > 0 ? (
            <div className="state state-warn">
              {unaccounted.length} expected coverage item{unaccounted.length === 1 ? "" : "s"} unaccounted.
            </div>
          ) : null}
        </div>
      </div>

      <div className="card">
        <h2>Findings in this run</h2>
        {findings.length === 0 ? (
          <Empty>No findings were discovered, rediscovered, validated, or retested in this run.</Empty>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Finding</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Proof</th>
                <th>Asset</th>
              </tr>
            </thead>
            <tbody>
              {findings.map((finding) => (
                <tr key={String(finding.finding_id)}>
                  <td>
                    <a href={`#/findings/${encodeURIComponent(String(finding.finding_id))}`}>
                      {String(finding.title || finding.finding_id)}
                    </a>
                    <div className="muted small mono">{String(finding.finding_id)}</div>
                  </td>
                  <td>
                    <Badge tone={`sev-${String(finding.severity || "info")}`}>
                      {String(finding.severity || "info")}
                    </Badge>
                  </td>
                  <td>
                    <Badge tone={String(finding.status || "unknown")}>
                      {String(finding.status || "UNKNOWN")}
                    </Badge>
                  </td>
                  <td>{String(finding.proof_level || "—")}</td>
                  <td className="mono small">{String(finding.asset || "—")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="two-col">
        <div className="card">
          <h2>Denied actions and pending approvals</h2>
          {denied.length === 0 && pending.length === 0 ? (
            <Empty>No denied actions or pending approvals were recorded.</Empty>
          ) : (
            <>
              {pending.length > 0 ? (
                <div className="sub-block">
                  <h3>Pending approvals</h3>
                  <JsonBlock value={pending} />
                </div>
              ) : null}
              {denied.length > 0 ? (
                <div className="sub-block">
                  <h3>Denied actions</h3>
                  <JsonBlock value={denied} />
                </div>
              ) : null}
            </>
          )}
        </div>
        <div className="card">
          <h2>Limitations</h2>
          {limitations.length === 0 ? (
            <Empty>No limitations recorded in the manifest.</Empty>
          ) : (
            <ul className="plain-list">
              {limitations.map((line, index) => (
                <li key={index}>{String(line)}</li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
