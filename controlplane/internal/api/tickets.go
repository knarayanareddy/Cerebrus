package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"aegis-controlplane/internal/auth"
)

var errStreamTicketLimit = errors.New("stream ticket limit reached")

// streamTicket is a short-lived, single-use credential for the SSE endpoint.
// Browsers cannot set an Authorization header on EventSource, so the console
// mints a ticket with a normal authenticated POST and puts only the ticket in
// the stream URL. Tickets are held in process memory (single-replica control
// plane) and removed on first use.
type streamTicket struct {
	Principal    auth.Principal
	EngagementID string
	ExpiresAt    time.Time
}

func (s *Server) cleanupStreamTicketsLocked(now time.Time) {
	for key, ticket := range s.streamTickets {
		if !now.Before(ticket.ExpiresAt) {
			delete(s.streamTickets, key)
		}
	}
}

func (s *Server) issueStreamTicket(p auth.Principal, engagementID string) (string, time.Time, error) {
	now := s.now()
	expiresAt := now.Add(s.cfg.StreamTicketTTL)
	raw, err := randomID("aegis_st_", 24)
	if err != nil {
		return "", time.Time{}, err
	}
	key := auth.HashToken(raw)
	s.ticketsMu.Lock()
	defer s.ticketsMu.Unlock()
	s.cleanupStreamTicketsLocked(now)
	if len(s.streamTickets) >= s.cfg.MaxStreamTicketsTotal {
		return "", time.Time{}, errStreamTicketLimit
	}
	perPrincipal := 0
	for _, existing := range s.streamTickets {
		if existing.Principal.UserID == p.UserID {
			perPrincipal++
		}
	}
	if perPrincipal >= s.cfg.MaxStreamTicketsPerPrincipal {
		return "", time.Time{}, errStreamTicketLimit
	}
	s.streamTickets[key] = streamTicket{
		Principal:    p,
		EngagementID: engagementID,
		ExpiresAt:    expiresAt,
	}
	return raw, expiresAt, nil
}

// consumeStreamTicket atomically removes a ticket and returns it only if it is
// unexpired. A second use of the same ticket returns false.
func (s *Server) consumeStreamTicket(raw string) (streamTicket, bool) {
	now := s.now()
	key := auth.HashToken(raw)
	s.ticketsMu.Lock()
	defer s.ticketsMu.Unlock()
	s.cleanupStreamTicketsLocked(now)
	ticket, ok := s.streamTickets[key]
	if !ok {
		return streamTicket{}, false
	}
	delete(s.streamTickets, key)
	if !now.Before(ticket.ExpiresAt) {
		return streamTicket{}, false
	}
	return ticket, true
}

func validTicketEngagement(id string) bool {
	if len(id) > 128 {
		return false
	}
	return !strings.ContainsAny(id, " \t\r\n/\\")
}

type eventsTicketRequest struct {
	EngagementID string `json:"engagement_id"`
}

// handleEventsTicket mints one single-use SSE ticket bound to the caller's
// user, role, tenant and (when supplied) engagement.
func (s *Server) handleEventsTicket(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	var req eventsTicketRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 8<<10); err != nil {
			writeDecodeError(w, err)
			return
		}
	}
	engagementID := strings.TrimSpace(req.EngagementID)
	if !validTicketEngagement(engagementID) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "invalid engagement_id")
		return
	}
	if engagementID != "" {
		if _, ok := s.loadDoc(r.Context(), p, "engagements", engagementID); !ok {
			writeError(w, http.StatusNotFound, "ENGAGEMENT_NOT_FOUND", "engagement not found")
			return
		}
	}
	if !s.ticketLimiter.allow("ticket|" + p.UserID) {
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many stream ticket requests; try again later")
		return
	}
	raw, expiresAt, err := s.issueStreamTicket(p, engagementID)
	if err != nil {
		if errors.Is(err, errStreamTicketLimit) {
			writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many outstanding stream tickets")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create stream ticket")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ticket":        raw,
		"token_type":    "StreamTicket",
		"engagement_id": engagementID,
		"expires_at":    expiresAt.Format(time.RFC3339),
	})
}
