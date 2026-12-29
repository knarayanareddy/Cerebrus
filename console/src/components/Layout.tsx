import type { ReactNode } from "react";
import type { Route, User } from "../types";
import type { StreamStatus } from "../sse";

const NAV: { name: Route["name"]; label: string }[] = [
  { name: "dashboard", label: "Dashboard" },
  { name: "runs", label: "Runs" },
  { name: "findings", label: "Findings" },
  { name: "approvals", label: "Approvals" },
  { name: "graph", label: "Agent tree" },
  { name: "coverage", label: "Coverage" },
  { name: "remediations", label: "Remediations" },
  { name: "admin", label: "Users & tokens" },
];

const ROLE_LABEL: Record<string, string> = {
  viewer: "Viewer",
  operator: "Operator",
  approver: "Approver",
  admin: "Admin",
};

interface LayoutProps {
  user: User;
  route: Route;
  engagements: { engagement_id: string; name?: string }[];
  engagementId: string;
  onSelectEngagement: (id: string) => void;
  onLogout: () => void;
  sseStatus: StreamStatus;
  children: ReactNode;
}

export function Layout({
  user,
  route,
  engagements,
  engagementId,
  onSelectEngagement,
  onLogout,
  sseStatus,
  children,
}: LayoutProps) {
  const streamLabel: Record<StreamStatus, string> = {
    off: "live stream off",
    connecting: "connecting…",
    open: "live",
    error: "reconnecting…",
  };
  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            A
          </span>
          <div>
            <div className="brand-title">Cerebrus — AEGIS Console</div>
            <div className="brand-sub">Authorized, evidence-first testing</div>
          </div>
        </div>
        <div className="topbar-right">
          <label className="engagement-picker">
            <span>Engagement</span>
            <select
              value={engagementId}
              onChange={(event) => onSelectEngagement(event.target.value)}
              aria-label="Select engagement"
            >
              <option value="">All / none</option>
              {engagements.map((eng) => (
                <option key={eng.engagement_id} value={eng.engagement_id}>
                  {eng.name ? `${eng.name} (${eng.engagement_id})` : eng.engagement_id}
                </option>
              ))}
            </select>
          </label>
          <span className={`stream-pill stream-${sseStatus}`} title="Server-Sent Events stream">
            <span className="dot" aria-hidden="true" />
            {streamLabel[sseStatus]}
          </span>
          <div className="user-chip">
            <span className="user-name">{user.username}</span>
            <span className={`role-badge role-${user.role}`}>{ROLE_LABEL[user.role] || user.role}</span>
          </div>
          <button type="button" className="btn btn-ghost" onClick={onLogout}>
            Log out
          </button>
        </div>
      </header>
      <div className="shell">
        <nav className="sidebar" aria-label="Main navigation">
          {NAV.filter((item) => item.name !== "admin" || user.role === "admin").map((item) => (
            <a
              key={item.name}
              href={`#/${item.name}`}
              className={`nav-link${route.name === item.name ? " active" : ""}`}
              aria-current={route.name === item.name ? "page" : undefined}
            >
              {item.label}
            </a>
          ))}
          <div className="sidebar-note">
            Actions are queued as jobs. The worker holds the signing key and executes them.
          </div>
        </nav>
        <main className="content">{children}</main>
      </div>
    </div>
  );
}
