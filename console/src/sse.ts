import { useEffect, useRef, useState } from "react";
import type { StreamEvent } from "./types";

// The server emits named SSE events (event: <type>). EventSource only calls
// onmessage for unnamed/message events, so register one listener per type.
export const EVENT_TYPES: readonly string[] = [
  "run.created",
  "run.started",
  "run.completed",
  "run.paused",
  "run.cancelled",
  "run.failed",
  "objective.started",
  "objective.completed",
  "objective.blocked",
  "action.decision.recorded",
  "action.executed",
  "action.failed",
  "approval.created",
  "approval.consumed",
  "finding.created",
  "finding.transitioned",
  "finding.rediscovered",
  "finding.proof_upgraded",
  "supervisor.intervention",
  "remediation.created",
  "remediation.verified",
  "remediation.rejected",
  "pr.draft_created",
  "retest.started",
  "retest.completed",
  "memory.created",
  "memory.retrieved",
  "model.called",
  "model.failed",
  "sandbox.created",
  "sandbox.destroyed",
  "skill.loaded",
  "auth.login",
  "auth.failed",
  "watch.tick",
  "outbox.published",
  "job.queued",
  "job.completed",
  "job.failed",
];

export type StreamStatus = "off" | "connecting" | "open" | "error";

/**
 * Subscribe to /api/v1/events/stream with a short-lived, single-use stream
 * ticket. The bearer session token stays in the Authorization header of the
 * ticket request and never appears in a URL. On a drop the hook fetches a new
 * ticket and reconnects with after_seq so missed events are replayed.
 */
export function useEventStream(
  token: string | null,
  engagementId: string | null,
  onEvent: (event: StreamEvent) => void,
  enabled: boolean,
): StreamStatus {
  const callbackRef = useRef(onEvent);
  callbackRef.current = onEvent;
  const [status, setStatus] = useState<StreamStatus>("off");

  useEffect(() => {
    if (!enabled || !token) {
      setStatus("off");
      return;
    }
    let cancelled = false;
    let source: EventSource | null = null;
    let retryTimer: number | null = null;
    let reconnectDelay = 2000;
    let lastSeq = 0;

    const clearRetry = () => {
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
        retryTimer = null;
      }
    };

    const scheduleReconnect = () => {
      if (cancelled) return;
      setStatus("error");
      clearRetry();
      const delay = reconnectDelay;
      reconnectDelay = Math.min(reconnectDelay * 2, 15000);
      retryTimer = window.setTimeout(() => {
        retryTimer = null;
        void connect();
      }, delay);
    };

    const connect = async () => {
      if (cancelled) return;
      clearRetry();
      setStatus("connecting");
      let ticket = "";
      try {
        const response = await fetch("/api/v1/events/ticket", {
          method: "POST",
          headers: {
            Accept: "application/json",
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ engagement_id: engagementId || "" }),
        });
        if (!response.ok) {
          scheduleReconnect();
          return;
        }
        const payload = await response.json();
        ticket = String(payload?.ticket || "");
      } catch {
        ticket = "";
      }
      if (cancelled) return;
      if (!ticket) {
        scheduleReconnect();
        return;
      }
      const params = new URLSearchParams({ ticket });
      if (engagementId) {
        params.set("engagement_id", engagementId);
      }
      if (lastSeq > 0) {
        params.set("after_seq", String(lastSeq));
      }
      let next: EventSource;
      try {
        next = new EventSource(`/api/v1/events/stream?${params.toString()}`);
      } catch {
        scheduleReconnect();
        return;
      }
      source = next;
      next.onopen = () => {
        reconnectDelay = 2000;
        setStatus("open");
      };
      next.onerror = () => {
        if (cancelled) return;
        next.close();
        if (source === next) {
          source = null;
        }
        scheduleReconnect();
      };
      const handle = (raw: MessageEvent<string>) => {
        if (raw.lastEventId) {
          const parsed = Number(raw.lastEventId);
          if (Number.isFinite(parsed) && parsed > lastSeq) {
            lastSeq = parsed;
          }
        }
        let data: Record<string, any> = {};
        try {
          data = JSON.parse(raw.data);
        } catch {
          data = { raw: raw.data };
        }
        if (typeof data.seq === "number" && data.seq > lastSeq) {
          lastSeq = data.seq;
        }
        const type = raw.type && raw.type !== "message" ? raw.type : String(data.type || "message");
        callbackRef.current({ type, data });
      };
      next.onmessage = handle;
      for (const eventType of EVENT_TYPES) {
        next.addEventListener(eventType, handle as EventListener);
      }
    };

    void connect();
    return () => {
      cancelled = true;
      clearRetry();
      if (source) {
        source.close();
        source = null;
      }
      setStatus("off");
    };
  }, [token, engagementId, enabled]);

  return status;
}
