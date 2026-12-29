import { useCallback, useEffect, useRef, useState } from "react";
import { api, clearToken, getToken, logout, me } from "./api";
import { useEventStream } from "./sse";
import { useSessionString } from "./hooks";
import type { Doc, Route, StreamEvent, User } from "./types";
import { Layout } from "./components/Layout";
import { Login } from "./views/Login";
import { Dashboard } from "./views/Dashboard";
import { RunsView } from "./views/Runs";
import { FindingsView } from "./views/Findings";
import { ApprovalsView } from "./views/Approvals";
import { GraphView } from "./views/Graph";
import { CoverageView } from "./views/Coverage";
import { RemediationsView } from "./views/Remediations";
import { AdminView } from "./views/Admin";

const ROUTE_NAMES: Route["name"][] = [
  "dashboard",
  "runs",
  "findings",
  "approvals",
  "graph",
  "coverage",
  "remediations",
  "admin",
];

function parseRoute(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const [name, ...rest] = raw.split("/");
  const decoded = rest.length ? decodeURIComponent(rest.join("/")) : undefined;
  switch (name) {
    case "runs":
      return { name: "runs", runId: decoded || undefined };
    case "findings":
      return { name: "findings", findingId: decoded || undefined };
    case "approvals":
      return { name: "approvals" };
    case "graph":
      return { name: "graph" };
    case "coverage":
      return { name: "coverage" };
    case "remediations":
      return { name: "remediations" };
    case "admin":
      return { name: "admin" };
    default:
      return { name: "dashboard" };
  }
}

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [booting, setBooting] = useState(true);
  const [token, setTokenState] = useState<string | null>(() => getToken());
  const [hash, setHash] = useState<string>(() => window.location.hash || "#/dashboard");
  const [engagements, setEngagements] = useState<Doc[]>([]);
  const [engagementId, setEngagementId] = useSessionString("aegis.engagement_id", "");
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [tick, setTick] = useState(0);
  const engagementIdRef = useRef(engagementId);
  engagementIdRef.current = engagementId;

  useEffect(() => {
    let alive = true;
    const existing = getToken();
    if (!existing) {
      setBooting(false);
      return;
    }
    me()
      .then((current) => {
        if (alive) {
          setUser(current);
          setTokenState(existing);
        }
      })
      .catch(() => {
        if (alive) {
          clearToken();
          setTokenState(null);
          setUser(null);
        }
      })
      .finally(() => {
        if (alive) {
          setBooting(false);
        }
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      setUser(null);
      setTokenState(null);
      setEvents([]);
    };
    window.addEventListener("aegis:unauthorized", onUnauthorized);
    return () => window.removeEventListener("aegis:unauthorized", onUnauthorized);
  }, []);

  useEffect(() => {
    const onHash = () => setHash(window.location.hash || "#/dashboard");
    window.addEventListener("hashchange", onHash);
    if (!window.location.hash) {
      window.location.hash = "#/dashboard";
    }
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    if (!user) {
      setEngagements([]);
      return;
    }
    let alive = true;
    const load = () => {
      api<{ items: Doc[] }>("/api/v1/engagements")
        .then((result) => {
          if (!alive) {
            return;
          }
          const items = Array.isArray(result.items) ? result.items : [];
          setEngagements(items);
          if (!engagementIdRef.current && items.length > 0) {
            setEngagementId(String(items[0].engagement_id || ""));
          }
        })
        .catch(() => {
          if (alive) {
            setEngagements([]);
          }
        });
    };
    load();
    // A new run creates the engagement document on the worker. Refresh the
    // picker periodically so a queued run shows up without a page reload.
    const timer = window.setInterval(load, 4000);
    return () => {
      alive = false;
      window.clearInterval(timer);
    };
  }, [user, setEngagementId]);

  const handleEvent = useCallback((event: StreamEvent) => {
    setEvents((previous) => {
      const next = [...previous, event];
      return next.length > 250 ? next.slice(next.length - 250) : next;
    });
    setTick((value) => value + 1);
  }, []);

  const sseStatus = useEventStream(
    token,
    engagementId || null,
    handleEvent,
    Boolean(user && token),
  );

  const handleLoggedIn = useCallback((loggedIn: User) => {
    setUser(loggedIn);
    setTokenState(getToken());
  }, []);

  const handleLogout = useCallback(async () => {
    await logout();
    setUser(null);
    setTokenState(null);
    setEvents([]);
  }, []);

  if (booting) {
    return (
      <div className="boot-screen" role="status" aria-live="polite">
        Loading console…
      </div>
    );
  }

  if (!user) {
    return <Login onLoggedIn={handleLoggedIn} />;
  }

  const route = parseRoute(hash);
  if (!ROUTE_NAMES.includes(route.name)) {
    window.location.hash = "#/dashboard";
  }

  let content;
  switch (route.name) {
    case "runs":
      content = (
        <RunsView
          user={user}
          engagementId={engagementId}
          tick={tick}
          runId={route.runId}
        />
      );
      break;
    case "findings":
      content = (
        <FindingsView
          user={user}
          engagementId={engagementId}
          tick={tick}
          findingId={route.findingId}
        />
      );
      break;
    case "approvals":
      content = <ApprovalsView user={user} engagementId={engagementId} tick={tick} />;
      break;
    case "graph":
      content = <GraphView engagementId={engagementId} tick={tick} />;
      break;
    case "coverage":
      content = <CoverageView engagementId={engagementId} tick={tick} />;
      break;
    case "remediations":
      content = <RemediationsView engagementId={engagementId} tick={tick} />;
      break;
    case "admin":
      content = <AdminView user={user} />;
      break;
    default:
      content = (
        <Dashboard
          user={user}
          engagementId={engagementId}
          engagements={engagements}
          tick={tick}
          events={events}
          sseStatus={sseStatus}
        />
      );
  }

  return (
    <Layout
      user={user}
      route={route}
      engagements={engagements as { engagement_id: string; name?: string }[]}
      engagementId={engagementId}
      onSelectEngagement={setEngagementId}
      onLogout={handleLogout}
      sseStatus={sseStatus}
    >
      {content}
    </Layout>
  );
}
