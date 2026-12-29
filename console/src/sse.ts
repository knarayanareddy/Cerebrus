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
 * Subscribe to /api/v1/events/stream with a bearer token in the query string.
 * The browser EventSource reconnects automatically and sends Last-Event-ID
 * from the `id:` fields the server emits; the server replays missed events.
 * The token is a short-lived session token and is never written to storage
 * beyond sessionStorage.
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
    setStatus("connecting");
    const params = new URLSearchParams({ token });
    if (engagementId) {
      params.set("engagement_id", engagementId);
    }
    let source: EventSource;
    try {
      source = new EventSource(`/api/v1/events/stream?${params.toString()}`);
    } catch {
      setStatus("error");
      return;
    }
    source.onopen = () => setStatus("open");
    source.onerror = () => setStatus("error");

    const handle = (raw: MessageEvent<string>) => {
      let data: Record<string, any> = {};
      try {
        data = JSON.parse(raw.data);
      } catch {
        data = { raw: raw.data };
      }
      const type = raw.type && raw.type !== "message" ? raw.type : String(data.type || "message");
      callbackRef.current({ type, data });
    };
    source.onmessage = handle;
    for (const eventType of EVENT_TYPES) {
      source.addEventListener(eventType, handle as EventListener);
    }
    return () => {
      source.close();
      setStatus("off");
    };
  }, [token, engagementId, enabled]);

  return status;
}
