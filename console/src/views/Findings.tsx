import { useEffect, useMemo, useState, type FormEvent } from "react";
import { api, errorText, post } from "../api";
import { useDebouncedValue, useFetch } from "../hooks";
import {
  automationOnlyTargets,
  canRun,
  canTransition,
  formatTime,
  humanNextStatuses,
  matchesFindingFilter,
  SEVERITIES,
  FINDING_STATUSES,
  shortId,
} from "../lib/lifecycle";
import type { Doc, Paged, User } from "../types";
import { Badge, Empty, ErrorBox, Field, JsonBlock, Loading } from "../components/ui";
import { JobStatus } from "../components/JobStatus";

function severityTone(severity: string): string {
  return `sev-${severity.toLowerCase()}`;
}

function statusTone(status: string): string {
  const key = status.toUpperCase();
  if (key === "VALIDATED" || key === "FIXED") return "ok";
  if (key === "FALSE_POSITIVE" || key === "ACCEPTED_RISK") return "neutral";
  if (key === "CANNOT_CONFIRM" || key === "RETEST_REQUIRED" || key === "FIX_READY") return "warn";
  return "info";
}

interface FindingsViewProps {
  user: User;
  engagementId: string;
  tick: number;
  findingId?: string;
}

export function FindingsView({ user, engagementId, tick, findingId }: FindingsViewProps) {
  if (findingId) {
    return (
      <FindingDetail user={user} engagementId={engagementId} tick={tick} findingId={findingId} />
    );
  }
  return <FindingList engagementId={engagementId} tick={tick} />;
}

function FindingList({ engagementId, tick }: { engagementId: string; tick: number }) {
  const refresh = useDebouncedValue(tick, 700);
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");

  const { data, loading, error, reload } = useFetch<Paged<Doc>>(
    () => {
      const params = new URLSearchParams({ limit: "200" });
      if (engagementId) params.set("engagement_id", engagementId);
      if (status) params.set("status", status);
      if (severity) params.set("severity", severity);
      return api<Paged<Doc>>(`/api/v1/findings?${params.toString()}`);
    },
    [engagementId, status, severity],
    refresh,
  );

  const rows = useMemo(() => {
    const items = Array.isArray(data?.items) ? data?.items ?? [] : [];
    return items.filter((finding) => matchesFindingFilter(finding, { search }));
  }, [data, search]);

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Findings</h1>
          <p className="muted">
            Every finding carries its proof level, evidence links, and legal lifecycle moves.
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh
        </button>
      </div>

      <div className="card filter-bar">
        <label>
          <span>Status</span>
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="">All statuses</option>
            {FINDING_STATUSES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span>Severity</span>
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">All severities</option>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </label>
        <label className="filter-grow">
          <span>Search</span>
          <input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="title, asset, class, or id"
          />
        </label>
      </div>

      {loading && !data ? (
        <Loading label="Loading findings…" />
      ) : error ? (
        <ErrorBox message={errorText(error)} onRetry={reload} />
      ) : rows.length === 0 ? (
        <Empty>
          <p>No findings match these filters.</p>
          <p className="muted">
            Findings appear after a run with source or URL input, and only confirmed ones count
            toward CI failures.
          </p>
        </Empty>
      ) : (
        <div className="card">
          <table className="table">
            <thead>
              <tr>
                <th>Finding</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Proof</th>
                <th>Asset</th>
                <th>Discovered in</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((finding) => (
                <tr key={String(finding.finding_id)}>
                  <td>
                    <a href={`#/findings/${encodeURIComponent(String(finding.finding_id))}`}>
                      {String(finding.title || finding.finding_id)}
                    </a>
                    <div className="muted small mono">{String(finding.finding_id)}</div>
                  </td>
                  <td>
                    <Badge tone={severityTone(String(finding.severity || "info"))}>
                      {String(finding.severity || "info")}
                    </Badge>
                  </td>
                  <td>
                    <Badge tone={statusTone(String(finding.status || ""))}>
                      {String(finding.status || "UNKNOWN")}
                    </Badge>
                  </td>
                  <td className="small">{String(finding.proof_level || "—")}</td>
                  <td className="mono small">{String(finding.asset || "—")}</td>
                  <td className="mono small">{shortId(finding.discovered_run_id, 20)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function FindingDetail({
  user,
  engagementId,
  tick,
  findingId,
}: {
  user: User;
  engagementId: string;
  tick: number;
  findingId: string;
}) {
  const refresh = useDebouncedValue(tick, 700);
  const [message, setMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reason, setReason] = useState("");
  const [activeJobId, setActiveJobId] = useState<string | null>(null);

  const [sourceAsset, setSourceAsset] = useState("");
  const [sourceRoot, setSourceRoot] = useState("");
  const [publishDraft, setPublishDraft] = useState(false);
  const [provider, setProvider] = useState("local");
  const [repo, setRepo] = useState("");
  const [baseBranch, setBaseBranch] = useState("main");
  const [retestUrl, setRetestUrl] = useState("");
  const [retestRunId, setRetestRunId] = useState("");

  const { data, loading, error, reload } = useFetch<{ finding: Doc; remediations: Doc[] }>(
    async () => {
      const result = await api<{ finding: Doc }>(
        `/api/v1/findings/${encodeURIComponent(findingId)}`,
      );
      let remediations: Doc[] = [];
      try {
        const params = new URLSearchParams({ finding_id: findingId });
        if (engagementId) params.set("engagement_id", engagementId);
        const page = await api<Paged<Doc>>(`/api/v1/remediations?${params.toString()}`);
        remediations = Array.isArray(page.items) ? page.items : [];
      } catch {
        remediations = [];
      }
      return { finding: result.finding, remediations };
    },
    [findingId, engagementId],
    refresh,
  );

  const finding = data?.finding;
  const asset = String(finding?.asset || "");
  useEffect(() => {
    if (asset && !sourceAsset) {
      setSourceAsset(asset);
    }
  }, [asset, sourceAsset]);

  async function transition(toStatus: string) {
    setBusy(true);
    setMessage(null);
    setActionError(null);
    try {
      const result = await post<Doc>(
        `/api/v1/findings/${encodeURIComponent(findingId)}/transition`,
        { to_status: toStatus, reason: reason.trim() },
      );
      setActiveJobId(result.job_id ? String(result.job_id) : null);
      setMessage(
        `Transition to ${toStatus} queued as job ${String(result.job_id || "?")}. ` +
          "The worker applies evidence and lifecycle rules before it commits the change.",
      );
      setReason("");
      window.setTimeout(reload, 1200);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitRemediate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    setActionError(null);
    try {
      const result = await post<Doc>(
        `/api/v1/findings/${encodeURIComponent(findingId)}/remediate`,
        {
          source_asset: sourceAsset.trim(),
          source_root: sourceRoot.trim(),
          publish: publishDraft,
          provider: publishDraft ? provider : "",
          repo: publishDraft && provider === "github" ? repo.trim() : "",
          base_branch: baseBranch.trim() || "main",
        },
      );
      setActiveJobId(result.job_id ? String(result.job_id) : null);
      setMessage(
        `Remediation job ${String(result.job_id || "?")} queued. ` +
          "The worker generates a constrained patch, runs checks, and drafts a PR only if it is verified.",
      );
      window.setTimeout(reload, 1200);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitRetest(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    setActionError(null);
    try {
      const result = await post<Doc>(
        `/api/v1/findings/${encodeURIComponent(findingId)}/retest`,
        {
          source_asset: sourceAsset.trim(),
          source_root: sourceRoot.trim(),
          target_url: retestUrl.trim(),
          run_id: retestRunId.trim(),
        },
      );
      setActiveJobId(result.job_id ? String(result.job_id) : null);
      setMessage(
        `Retest job ${String(result.job_id || "?")} queued. ` +
          "Fixed needs a new completed run, fresh evidence, and a matching environment.",
      );
      window.setTimeout(reload, 1200);
    } catch (err) {
      setActionError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  if (loading && !data) {
    return <Loading label="Loading finding…" />;
  }
  if (error) {
    return <ErrorBox message={errorText(error)} onRetry={reload} />;
  }
  if (!finding) {
    return <Empty>Finding not found.</Empty>;
  }

  const status = String(finding.status || "UNKNOWN");
  const moves = humanNextStatuses(status);
  const automated = automationOnlyTargets(status);
  const canMove = canTransition(user.role) && moves.length > 0;
  const history = Array.isArray(finding.history) ? finding.history : [];
  const evidenceRefs = Array.isArray(finding.evidence_refs) ? finding.evidence_refs : [];
  const verificationRefs = Array.isArray(finding.verification_evidence_refs)
    ? finding.verification_evidence_refs
    : [];
  const canRemediate = canRun(user.role) && status === "VALIDATED";
  const canRetest = canRun(user.role) && status === "RETEST_REQUIRED";
  const remediations = data?.remediations || [];

  return (
    <section>
      <div className="page-head">
        <div>
          <div className="crumb">
            <a href="#/findings">← All findings</a>
          </div>
          <h1>{String(finding.title || finding.finding_id)}</h1>
          <p className="muted">
            <span className="mono">{String(finding.finding_id)}</span> · engagement{" "}
            {String(finding.engagement_id || "—")}
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh
        </button>
      </div>

      {message ? (
        <div className="state state-ok" role="status">
          {message}
        </div>
      ) : null}
      {actionError ? <ErrorBox message={actionError} /> : null}
      <JobStatus jobId={activeJobId} user={user} onDone={() => reload()} />

      <div className="card">
        <div className="badge-row">
          <Badge tone={severityTone(String(finding.severity || "info"))}>
            severity: {String(finding.severity || "info")}
          </Badge>
          <Badge tone={statusTone(status)}>status: {status}</Badge>
          <Badge tone="neutral">proof: {String(finding.proof_level || "—")}</Badge>
          <Badge tone="neutral">class: {String(finding.vulnerability_class || "—")}</Badge>
        </div>
        <p className="finding-description">{String(finding.description || "No description recorded.")}</p>
        {finding.remediation ? (
          <>
            <h2>Suggested remediation</h2>
            <p>{String(finding.remediation)}</p>
          </>
        ) : null}
      </div>

      <div className="two-col">
        <div className="card">
          <h2>Finding facts</h2>
          <dl className="fields">
            <Field label="Asset">
              <span className="mono">{String(finding.asset || "—")}</span>
            </Field>
            <Field label="Created by">{String(finding.created_by || "—")} at {formatTime(finding.created_at)}</Field>
            <Field label="Updated">{formatTime(finding.updated_at)}</Field>
            <Field label="Discovered run">
              <span className="mono small">{String(finding.discovered_run_id || "—")}</span>
            </Field>
            <Field label="Validated in run">
              <span className="mono small">{String(finding.validated_run_id || "—")}</span>
              {finding.validated_by ? ` by ${String(finding.validated_by)}` : ""}
            </Field>
            <Field label="Retest run">
              <span className="mono small">{String(finding.retest_run_id || "—")}</span>
            </Field>
            <Field label="Discovery environment digest">
              <span className="mono small">{String(finding.discovery_environment_digest || "—")}</span>
            </Field>
            <Field label="Retest environment digest">
              <span className="mono small">{String(finding.retest_environment_digest || "—")}</span>
            </Field>
            <Field label="Dedup key">
              <span className="mono small">{String(finding.dedup_key || "—")}</span>
            </Field>
            <Field label="Location">
              {finding.location && Object.keys(finding.location).length > 0 ? (
                <JsonBlock value={finding.location} />
              ) : (
                "—"
              )}
            </Field>
          </dl>
        </div>

        <div className="card">
          <h2>Lifecycle</h2>
          {canMove ? (
            <>
              <label>
                <span>Reason for the transition (recorded in history)</span>
                <textarea
                  rows={2}
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  placeholder="e.g. confirmed by reviewer, false positive because …, accepted by owner"
                  maxLength={2000}
                />
              </label>
              <div className="actions-row">
                {moves.map((target) => (
                  <button
                    key={target}
                    type="button"
                    className={`btn ${target === "FALSE_POSITIVE" || target === "CANNOT_CONFIRM" ? "btn-ghost" : ""}`}
                    disabled={busy}
                    onClick={() => transition(target)}
                  >
                    Move to {target}
                  </button>
                ))}
              </div>
              <p className="muted small">
                Moves are queued as jobs. The worker enforces the state machine and evidence checks;
                an illegal or unproven move fails in the worker and leaves the finding unchanged.
              </p>
            </>
          ) : (
            <Empty>
              {moves.length > 0
                ? "Your role can read findings but not change their status."
                : automated.length > 0
                  ? `No manual moves. ${automated.join(" and ")} are set by automated verification only.`
                  : "This finding status is terminal. No lifecycle moves remain."}
            </Empty>
          )}
          {automated.length > 0 ? (
            <p className="muted small">
              Automated transitions: {automated.join(", ")}. The control plane does not accept these
              as manual moves. The Verifier sets VALIDATED after independent evidence, and the
              retest worker sets FIXED after a clean retest run with fresh evidence.
            </p>
          ) : null}
          <h3>History</h3>
          {history.length === 0 ? (
            <Empty>No history entries.</Empty>
          ) : (
            <table className="table table-compact">
              <thead>
                <tr>
                  <th>At</th>
                  <th>Move</th>
                  <th>Actor</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {history.map((entry, index) => {
                  const item = entry as Record<string, unknown>;
                  const move = item.from || item.to
                    ? `${String(item.from ?? "—")} → ${String(item.to ?? "—")}`
                    : String(item.event || "event");
                  return (
                    <tr key={index}>
                      <td className="small">{formatTime(item.at)}</td>
                      <td className="small">{move}</td>
                      <td className="small mono">{String(item.actor || "—")}</td>
                      <td className="small">{String(item.reason || "")}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="two-col">
        <div className="card">
          <h2>Evidence references</h2>
          {evidenceRefs.length === 0 ? (
            <Empty>No evidence references.</Empty>
          ) : (
            <ul className="mono-list">
              {evidenceRefs.map((ref) => (
                <li key={String(ref)}>{String(ref)}</li>
              ))}
            </ul>
          )}
          <h3>Independent verification evidence</h3>
          {verificationRefs.length === 0 ? (
            <Empty>No independent verification evidence recorded yet.</Empty>
          ) : (
            <ul className="mono-list">
              {verificationRefs.map((ref) => (
                <li key={String(ref)}>{String(ref)}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="card">
          <h2>Remediation and retest</h2>
          {canRemediate ? (
            <form className="form-stack" onSubmit={submitRemediate}>
              <label>
                <span>Source asset</span>
                <input
                  value={sourceAsset}
                  onChange={(event) => setSourceAsset(event.target.value)}
                  placeholder="repo:local/vulnlab"
                  required
                />
              </label>
              <label>
                <span>Source root on the worker host</span>
                <input
                  value={sourceRoot}
                  onChange={(event) => setSourceRoot(event.target.value)}
                  placeholder="labs/vulnerable_app"
                  required
                />
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={publishDraft}
                  onChange={(event) => setPublishDraft(event.target.checked)}
                />
                <span>Open a draft pull request after verification (never merged by AEGIS)</span>
              </label>
              {publishDraft ? (
                <>
                  <label>
                    <span>Forge</span>
                    <select value={provider} onChange={(event) => setProvider(event.target.value)}>
                      <option value="local">Local git branch + PR body</option>
                      <option value="github">GitHub draft PR (token stays on the worker)</option>
                    </select>
                  </label>
                  {provider === "github" ? (
                    <>
                      <label>
                        <span>Repository (owner/name)</span>
                        <input
                          value={repo}
                          onChange={(event) => setRepo(event.target.value)}
                          placeholder="org/repo"
                          required
                        />
                      </label>
                      <label>
                        <span>Base branch</span>
                        <input value={baseBranch} onChange={(event) => setBaseBranch(event.target.value)} />
                      </label>
                    </>
                  ) : null}
                </>
              ) : null}
              <button type="submit" className="btn btn-primary" disabled={busy}>
                Queue remediation
              </button>
            </form>
          ) : (
            <p className="muted small">
              {canRun(user.role)
                ? "Remediation is available when the finding is VALIDATED."
                : "Remediation needs the operator or admin role."}
            </p>
          )}

          {canRetest ? (
            <form className="form-stack" onSubmit={submitRetest}>
              <h3>Retest in a clean environment</h3>
              <p className="muted small">
                Pass a clean copy rebuilt from the proposed commit. Fixed needs a new completed run,
                fresh evidence, and a matching environment digest.
              </p>
              <label>
                <span>Source asset</span>
                <input
                  value={sourceAsset}
                  onChange={(event) => setSourceAsset(event.target.value)}
                  required
                />
              </label>
              <label>
                <span>Clean source root on the worker host</span>
                <input
                  value={sourceRoot}
                  onChange={(event) => setSourceRoot(event.target.value)}
                  required
                />
              </label>
              <label>
                <span>Target URL (optional)</span>
                <input
                  value={retestUrl}
                  onChange={(event) => setRetestUrl(event.target.value)}
                  placeholder="http://127.0.0.1:8080/"
                />
              </label>
              <label>
                <span>Run id (optional)</span>
                <input
                  value={retestRunId}
                  onChange={(event) => setRetestRunId(event.target.value)}
                  placeholder="leave empty to generate"
                />
              </label>
              <button type="submit" className="btn btn-primary" disabled={busy}>
                Queue retest
              </button>
            </form>
          ) : null}
          {!canRetest && status === "RETEST_REQUIRED" && canRun(user.role) ? (
            <p className="muted small">Retest is available while the finding is RETEST_REQUIRED.</p>
          ) : null}

          <h3>Remediation records</h3>
          {remediations.length === 0 ? (
            <Empty>No remediation records for this finding yet.</Empty>
          ) : (
            <div className="stack">
              {remediations.map((rem) => (
                <div className="sub-card" key={String(rem.remediation_id)}>
                  <div className="row-between">
                    <strong className="mono small">{String(rem.remediation_id)}</strong>
                    <Badge tone={String(rem.status || "").toLowerCase()}>
                      {String(rem.status || "UNKNOWN")}
                    </Badge>
                  </div>
                  {rem.root_cause ? <p>{String(rem.root_cause)}</p> : null}
                  {rem.reason ? <p className="muted small">Reason: {String(rem.reason)}</p> : null}
                  {rem.diff ? <pre className="diff-block">{String(rem.diff)}</pre> : null}
                  {rem.pr ? (
                    <div className="small">
                      Draft PR: {String((rem.pr as Doc).provider || "forge")} · branch{" "}
                      <span className="mono">{String((rem.pr as Doc).branch || "—")}</span> · draft=
                      {String((rem.pr as Doc).draft)} · merged={String((rem.pr as Doc).merged ?? false)}
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
