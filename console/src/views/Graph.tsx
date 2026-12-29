import { useMemo } from "react";
import { api, errorText } from "../api";
import { useDebouncedValue, useFetch } from "../hooks";
import { countBy } from "../lib/lifecycle";
import type { GraphEdge, GraphNode, GraphResponse } from "../types";
import { Badge, Empty, ErrorBox, Loading } from "../components/ui";

const MAX_DEPTH = 12;

function TreeNode({
  node,
  incomingEdge,
  byId,
  outgoing,
  seen,
  depth,
}: {
  node: GraphNode;
  incomingEdge?: string;
  byId: Map<string, GraphNode>;
  outgoing: Map<string, GraphEdge[]>;
  seen: Set<string>;
  depth: number;
}) {
  const edges = outgoing.get(node.id) || [];
  return (
    <li>
      <div className="tree-node">
        {incomingEdge ? <span className="edge-label">{incomingEdge}</span> : null}
        <Badge tone={node.type}>{node.type}</Badge>
        <span className="tree-label">{node.label || node.id}</span>
        <span className="muted small mono">{node.id}</span>
      </div>
      {edges.length > 0 && depth < MAX_DEPTH ? (
        <ul>
          {edges.map((edge) => {
            const child = byId.get(edge.target);
            if (!child) {
              return (
                <li key={edge.id} className="muted small">
                  <span className="edge-label">{edge.type}</span> missing node {edge.target}
                </li>
              );
            }
            if (seen.has(child.id)) {
              return (
                <li key={edge.id} className="muted small">
                  <span className="edge-label">{edge.type}</span> ↺ {child.label || child.id} (already shown above)
                </li>
              );
            }
            return (
              <TreeNode
                key={edge.id}
                node={child}
                incomingEdge={edge.type}
                byId={byId}
                outgoing={outgoing}
                seen={new Set([...seen, child.id])}
                depth={depth + 1}
              />
            );
          })}
        </ul>
      ) : null}
      {edges.length > 0 && depth >= MAX_DEPTH ? (
        <div className="muted small">Deeper branches are omitted after depth {MAX_DEPTH}.</div>
      ) : null}
    </li>
  );
}

export function GraphView({ engagementId, tick }: { engagementId: string; tick: number }) {
  const refresh = useDebouncedValue(tick, 700);
  const { data, loading, error, reload } = useFetch<GraphResponse>(
    () => api<GraphResponse>(`/api/v1/engagements/${encodeURIComponent(engagementId)}/graph`),
    [engagementId],
    refresh,
  );

  const model = useMemo(() => {
    const nodes = Array.isArray(data?.nodes) ? data.nodes : [];
    const edges = Array.isArray(data?.edges) ? data.edges : [];
    const byId = new Map<string, GraphNode>();
    for (const node of nodes) {
      byId.set(node.id, node);
    }
    const outgoing = new Map<string, GraphEdge[]>();
    for (const edge of edges) {
      const list = outgoing.get(edge.source) || [];
      list.push(edge);
      outgoing.set(edge.source, list);
    }
    const root =
      nodes.find((node) => node.id === `engagement:${engagementId}`) ||
      nodes.find((node) => node.type === "engagement") ||
      null;
    const reachable = new Set<string>();
    if (root) {
      const stack = [root.id];
      while (stack.length > 0) {
        const current = stack.pop() as string;
        if (reachable.has(current)) continue;
        reachable.add(current);
        for (const edge of outgoing.get(current) || []) {
          if (byId.has(edge.target) && !reachable.has(edge.target)) {
            stack.push(edge.target);
          }
        }
      }
    }
    return {
      nodes,
      edges,
      byId,
      outgoing,
      root,
      others: nodes.filter((node) => !reachable.has(node.id)),
      typeCounts: countBy(nodes as unknown as Record<string, unknown>[], "type"),
      edgeCounts: countBy(edges as unknown as Record<string, unknown>[], "type"),
    };
  }, [data, engagementId]);

  if (!engagementId) {
    return (
      <section>
        <div className="page-head">
          <div>
            <h1>Agent tree</h1>
            <p className="muted">Choose an engagement to view its asset and exploration graph.</p>
          </div>
        </div>
        <Empty>
          <p>No engagement is selected. Use the engagement picker in the top bar.</p>
        </Empty>
      </section>
    );
  }
  if (loading && !data) {
    return <Loading label="Loading graph…" />;
  }
  if (error) {
    return <ErrorBox message={errorText(error)} onRetry={reload} />;
  }

  return (
    <section>
      <div className="page-head">
        <div>
          <h1>Agent tree</h1>
          <p className="muted">
            Engagement → runs → objectives and actions, plus findings, remediations, and retests.
            Built from stored documents only; labels are redacted by the server.
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh
        </button>
      </div>

      <div className="card-grid">
        <div className="card metric">
          <div className="metric-label">Nodes</div>
          <div className="metric-value">{model.nodes.length}</div>
          <div className="metric-sub">{Object.keys(model.typeCounts).length} node types</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Edges</div>
          <div className="metric-value">{model.edges.length}</div>
          <div className="metric-sub">{Object.keys(model.edgeCounts).length} edge types</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Runs</div>
          <div className="metric-value">{model.typeCounts.run || 0}</div>
          <div className="metric-sub">Stored runs in this engagement</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Findings</div>
          <div className="metric-value">{model.typeCounts.finding || 0}</div>
          <div className="metric-sub">{model.typeCounts.remediation || 0} remediation nodes</div>
        </div>
      </div>

      <div className="card">
        <h2>Exploration tree</h2>
        {model.root ? (
          <ul className="tree" aria-label="Engagement exploration tree">
            <TreeNode
              node={model.root}
              byId={model.byId}
              outgoing={model.outgoing}
              seen={new Set([model.root.id])}
              depth={0}
            />
          </ul>
        ) : (
          <Empty>
            No graph nodes for this engagement yet. Run a scan or add findings to populate the tree.
          </Empty>
        )}
        {model.others.length > 0 ? (
          <>
            <h3>Other nodes</h3>
            <ul className="plain-list">
              {model.others.map((node) => (
                <li key={node.id}>
                  <Badge tone={node.type}>{node.type}</Badge> {node.label || node.id}{" "}
                  <span className="muted small mono">{node.id}</span>
                </li>
              ))}
            </ul>
          </>
        ) : null}
      </div>

      <div className="two-col">
        <div className="card">
          <h2>Node types</h2>
          <div className="status-list">
            {Object.entries(model.typeCounts)
              .sort((a, b) => b[1] - a[1])
              .map(([type, count]) => (
                <div className="status-row" key={type}>
                  <Badge tone={type}>{type}</Badge>
                  <span className="status-count">{count}</span>
                </div>
              ))}
          </div>
        </div>
        <div className="card">
          <h2>Edge types</h2>
          <div className="status-list">
            {Object.entries(model.edgeCounts)
              .sort((a, b) => b[1] - a[1])
              .map(([type, count]) => (
                <div className="status-row" key={type}>
                  <span className="edge-label">{type}</span>
                  <span className="status-count">{count}</span>
                </div>
              ))}
          </div>
        </div>
      </div>

      <div className="card">
        <details>
          <summary>All edges ({model.edges.length})</summary>
          <table className="table table-compact">
            <thead>
              <tr>
                <th>Source</th>
                <th>Relation</th>
                <th>Target</th>
              </tr>
            </thead>
            <tbody>
              {model.edges.map((edge) => (
                <tr key={edge.id}>
                  <td className="mono small">{edge.source}</td>
                  <td>
                    <span className="edge-label">{edge.type}</span>
                  </td>
                  <td className="mono small">{edge.target}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      </div>
    </section>
  );
}
