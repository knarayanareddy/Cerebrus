package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

// handleSSE streams run events as Server-Sent Events. Authentication accepts the
// standard Authorization header or a ?token= query parameter (EventSource).
func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if token == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing bearer token")
		return
	}
	p, err := s.authenticate(r.Context(), token)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid token")
		return
	}
	if !auth.Allowed(p.Role, auth.PermRead) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "role does not allow this action")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "streaming is not supported")
		return
	}
	eng := r.URL.Query().Get("engagement_id")
	tenant := p.TenantID
	if tenant == "" {
		tenant = "default"
	}
	lastSeq := int64(0)
	if hdr := strings.TrimSpace(r.Header.Get("Last-Event-ID")); hdr != "" {
		if n, err := strconv.ParseInt(hdr, 10, 64); err == nil && n >= 0 {
			lastSeq = n
		}
	} else if raw := r.URL.Query().Get("after_seq"); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n >= 0 {
			lastSeq = n
		}
	}

	var notify <-chan struct{}
	if notifier, ok := s.store.(store.EventNotifier); ok {
		if ch, err := notifier.Notify(r.Context()); err == nil {
			notify = ch
		}
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "retry: 3000\n\n")
	flusher.Flush()

	poll := time.NewTicker(s.cfg.SSEPollInterval)
	defer poll.Stop()
	heartbeat := time.NewTicker(s.cfg.SSEHeartbeat)
	defer heartbeat.Stop()

	sendPending := func() bool {
		events, err := s.store.ListEvents(r.Context(), store.EventQuery{
			TenantID: tenant, EngagementID: eng, AfterSeq: lastSeq, Limit: 200,
		})
		if err != nil {
			return false
		}
		for _, ev := range events {
			payload := map[string]any{}
			for k, v := range ev.JSON {
				payload[k] = v
			}
			if _, ok := payload["seq"]; !ok {
				payload["seq"] = ev.Seq
			}
			if _, ok := payload["type"]; !ok {
				payload["type"] = ev.Type
			}
			data, err := json.Marshal(payload)
			if err != nil {
				continue
			}
			eventType := strings.NewReplacer("\r", " ", "\n", " ").Replace(ev.Type)
			if eventType == "" {
				eventType = "message"
			}
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, eventType, data); err != nil {
				return false
			}
			lastSeq = ev.Seq
		}
		if len(events) > 0 {
			flusher.Flush()
		}
		return true
	}

	if !sendPending() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-poll.C:
			if !sendPending() {
				return
			}
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case <-notify:
			if !sendPending() {
				return
			}
		}
	}
}
