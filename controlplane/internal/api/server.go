// Package api implements the AEGIS control-plane REST, SSE, and GraphQL API.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

const (
	serviceName    = "aegis-controlplane"
	serviceVersion = "1.0.0"
	maxBodyBytes   = 1 << 20 // 1 MiB
)

// Config holds runtime settings from the environment.
type Config struct {
	ListenAddr             string
	ConsoleDir             string
	RunsDir                string
	BootstrapAdminUser     string
	BootstrapAdminPassword string
	MigrationsPath         string
	SSEPollInterval        time.Duration
	SSEHeartbeat           time.Duration
	DevInsecureHTTP        bool
}

// DefaultConfig returns safe local defaults.
func DefaultConfig() Config {
	return Config{
		ListenAddr:      "127.0.0.1:8080",
		ConsoleDir:      "../console/dist",
		RunsDir:         "./runs",
		SSEPollInterval: 750 * time.Millisecond,
		SSEHeartbeat:    15 * time.Second,
	}
}

// Server is the control-plane HTTP server.
type Server struct {
	store   store.Store
	cfg     Config
	mux     *http.ServeMux
	limiter *loginLimiter
	metrics *metrics
	logger  *log.Logger
	now     func() time.Time
	handler http.Handler
}

type ctxKey string

const (
	ctxPrincipal ctxKey = "principal"
	ctxRequestID ctxKey = "request_id"
)

type metrics struct {
	mu       sync.Mutex
	requests map[string]int64
}

func newMetrics() *metrics { return &metrics{requests: map[string]int64{}} }

func (m *metrics) inc(method string, code int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[fmt.Sprintf("%s|%d", method, code)]++
}

// New builds the server and its routes.
func New(st store.Store, cfg Config) *Server {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultConfig().ListenAddr
	}
	if cfg.ConsoleDir == "" {
		cfg.ConsoleDir = DefaultConfig().ConsoleDir
	}
	if cfg.RunsDir == "" {
		cfg.RunsDir = DefaultConfig().RunsDir
	}
	if cfg.SSEPollInterval <= 0 {
		cfg.SSEPollInterval = DefaultConfig().SSEPollInterval
	}
	if cfg.SSEHeartbeat <= 0 {
		cfg.SSEHeartbeat = DefaultConfig().SSEHeartbeat
	}
	s := &Server{
		store:   st,
		cfg:     cfg,
		mux:     http.NewServeMux(),
		limiter: newLoginLimiter(5, time.Minute),
		metrics: newMetrics(),
		logger:  log.New(os.Stderr, "", 0),
		now:     func() time.Time { return time.Now().UTC() },
	}
	s.routes()
	s.handler = s.wrap(s.mux)
	return s
}

// SetLogger overrides the JSON log destination (tests).
func (s *Server) SetLogger(l *log.Logger) { s.logger = l }

// SetClock overrides the clock (tests).
func (s *Server) SetClock(fn func() time.Time) { s.now = fn }

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) routes() {
	// Unauthenticated.
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /readyz", s.handleReady)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)

	// Auth / identity.
	s.mux.Handle("POST /api/v1/auth/logout", s.require(auth.PermRead, s.handleLogout))
	s.mux.Handle("GET /api/v1/me", s.require(auth.PermRead, s.handleMe))
	s.mux.Handle("GET /api/v1/users", s.require(auth.PermAdmin, s.handleListUsers))
	s.mux.Handle("POST /api/v1/users", s.require(auth.PermAdmin, s.handleCreateUser))
	s.mux.Handle("GET /api/v1/tokens", s.require(auth.PermRead, s.handleListTokens))
	s.mux.Handle("POST /api/v1/tokens", s.require(auth.PermRead, s.handleCreateToken))
	s.mux.Handle("DELETE /api/v1/tokens/{id}", s.require(auth.PermRead, s.handleRevokeToken))

	// Engagements.
	s.mux.Handle("GET /api/v1/engagements", s.require(auth.PermRead, s.handleListEngagements))
	s.mux.Handle("GET /api/v1/engagements/{id}", s.require(auth.PermRead, s.handleGetEngagement))
	s.mux.Handle("GET /api/v1/engagements/{id}/graph", s.require(auth.PermRead, s.handleEngagementGraph))
	s.mux.Handle("GET /api/v1/engagements/{id}/coverage", s.require(auth.PermRead, s.handleEngagementCoverage))

	// Runs.
	s.mux.Handle("GET /api/v1/runs", s.require(auth.PermRead, s.handleListRuns))
	s.mux.Handle("POST /api/v1/runs", s.require(auth.PermRun, s.handleCreateRun))
	s.mux.Handle("GET /api/v1/runs/{id}", s.require(auth.PermRead, s.handleGetRun))
	s.mux.Handle("POST /api/v1/runs/{id}/{action}", s.require(auth.PermRun, s.handleRunControl))

	// Jobs.
	s.mux.Handle("GET /api/v1/jobs/{id}", s.require(auth.PermRead, s.handleGetJob))
	s.mux.Handle("POST /api/v1/jobs/{id}/retry", s.require(auth.PermRun, s.handleRetryJob))

	// Findings and remediation.
	s.mux.Handle("GET /api/v1/findings", s.require(auth.PermRead, s.handleListFindings))
	s.mux.Handle("GET /api/v1/findings/{id}", s.require(auth.PermRead, s.handleGetFinding))
	s.mux.Handle("POST /api/v1/findings/{id}/transition", s.require(auth.PermTransition, s.handleFindingTransition))
	s.mux.Handle("POST /api/v1/findings/{id}/remediate", s.require(auth.PermRun, s.handleFindingRemediate))
	s.mux.Handle("POST /api/v1/findings/{id}/retest", s.require(auth.PermRun, s.handleFindingRetest))
	s.mux.Handle("GET /api/v1/remediations", s.require(auth.PermRead, s.handleListRemediations))
	s.mux.Handle("GET /api/v1/remediations/{id}", s.require(auth.PermRead, s.handleGetRemediation))

	// Actions and approvals.
	s.mux.Handle("GET /api/v1/actions", s.require(auth.PermRead, s.handleListActions))
	s.mux.Handle("POST /api/v1/actions/{id}/approve", s.require(auth.PermApprove, s.handleApproveAction))
	s.mux.Handle("GET /api/v1/approvals", s.require(auth.PermRead, s.handleListApprovals))

	// Events.
	s.mux.Handle("GET /api/v1/events", s.require(auth.PermRead, s.handleListEvents))
	s.mux.HandleFunc("GET /api/v1/events/stream", s.handleSSE)

	// GraphQL.
	s.mux.Handle("POST /api/v1/graphql", s.require(auth.PermRead, s.handleGraphQL))

	// Console fallback.
	s.mux.HandleFunc("/", s.handleConsole)
}

// ---- middleware ----------------------------------------------------------

type statusRecorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.wrote {
		sr.status = code
		sr.wrote = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wrote {
		sr.status = http.StatusOK
		sr.wrote = true
	}
	return sr.ResponseWriter.Write(p)
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func newRequestID() string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	return "req_" + hex.EncodeToString(buf)
}

func validRequestID(s string) bool {
	if len(s) < 4 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

func (s *Server) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		reqID := r.Header.Get("X-Request-ID")
		if !validRequestID(reqID) {
			reqID = newRequestID()
		}
		w.Header().Set("X-Request-ID", reqID)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
		r = r.WithContext(ctx)
		defer func() {
			if p := recover(); p != nil {
				s.logLine(map[string]any{
					"level": "error", "msg": "panic recovered", "request_id": reqID,
					"method": r.Method, "path": r.URL.Path, "panic": fmt.Sprint(p),
				})
				if !rec.wrote {
					writeError(rec, http.StatusInternalServerError, "INTERNAL_ERROR", "internal server error")
				}
			}
			if !rec.wrote {
				rec.status = http.StatusOK
			}
			s.metrics.inc(r.Method, rec.status)
			entry := map[string]any{
				"level": "info", "msg": "request", "request_id": reqID,
				"method": r.Method, "path": r.URL.Path, "status": rec.status,
				"duration_ms": time.Since(start).Milliseconds(),
			}
			if rec.status >= 500 {
				entry["level"] = "error"
			}
			s.logLine(entry)
		}()
		next.ServeHTTP(rec, r)
	})
}

func (s *Server) logLine(entry map[string]any) {
	entry["ts"] = s.now().Format(time.RFC3339Nano)
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	s.logger.Println(string(raw))
}

// require authenticates the bearer token and enforces RBAC.
func (s *Server) require(perm auth.Permission, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid bearer token")
			return
		}
		principal, err := s.authenticate(r.Context(), token)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "missing or invalid bearer token")
			return
		}
		if !auth.Allowed(principal.Role, perm) {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "role does not allow this action")
			return
		}
		ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), ctxPrincipal, principal), 30*time.Second)
		defer cancel()
		next(w, r.WithContext(ctx))
	})
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (s *Server) authenticate(ctx context.Context, token string) (auth.Principal, error) {
	if len(token) < 8 || len(token) > 256 {
		return auth.Principal{}, errors.New("bad token")
	}
	hash := auth.HashToken(token)
	now := s.now()
	if strings.HasPrefix(token, "aegis_sess_") {
		sess, user, err := s.store.GetSession(ctx, hash)
		if err != nil {
			return auth.Principal{}, err
		}
		if user.Disabled || auth.CredentialsExpired(now, &sess.ExpiresAt, sess.RevokedAt) {
			return auth.Principal{}, errors.New("expired session")
		}
		if !auth.ValidRole(user.Role) {
			return auth.Principal{}, errors.New("invalid role")
		}
		return auth.Principal{UserID: user.UserID, Username: user.Username, Role: user.Role, TenantID: "default", TokenHash: hash}, nil
	}
	if strings.HasPrefix(token, "aegis_") {
		apiTok, user, err := s.store.ResolveAPIToken(ctx, hash)
		if err != nil {
			return auth.Principal{}, err
		}
		if user.Disabled || auth.CredentialsExpired(now, apiTok.ExpiresAt, apiTok.RevokedAt) {
			return auth.Principal{}, errors.New("expired token")
		}
		role, tenant, err := auth.EffectiveRole(user.Role, apiTok.Scopes)
		if err != nil {
			return auth.Principal{}, err
		}
		return auth.Principal{UserID: user.UserID, Username: user.Username, Role: role, TenantID: tenant, TokenHash: hash, IsAPI: true}, nil
	}
	return auth.Principal{}, errors.New("unknown token type")
}

func principalFrom(ctx context.Context) auth.Principal {
	p, _ := ctx.Value(ctxPrincipal).(auth.Principal)
	return p
}

// ---- response helpers ----------------------------------------------------

type errorBody struct {
	Error apiError `json:"error"`
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{Error: apiError{Code: code, Message: message}})
}

// decodeJSON reads at most max bytes of JSON and rejects unknown fields and
// trailing data.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 || maxBytes > maxBodyBytes {
		maxBytes = maxBodyBytes
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
			return errors.New("content type must be application/json")
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errBodyTooLarge
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

var errBodyTooLarge = errors.New("request body too large")

func writeDecodeError(w http.ResponseWriter, err error) {
	if errors.Is(err, errBodyTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "request body exceeds the size limit")
		return
	}
	writeError(w, http.StatusBadRequest, "INVALID_JSON", "invalid JSON body")
}

func queryLimit(r *http.Request, def, max int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return def
	}
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func queryOffset(r *http.Request) int {
	raw := r.URL.Query().Get("offset")
	if raw == "" {
		return 0
	}
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil || n < 0 {
		return 0
	}
	return n
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) ensureRunsDir() error {
	return os.MkdirAll(s.cfg.RunsDir, 0o700)
}

func (s *Server) runOutDir(runID string) string {
	return filepath.Join(s.cfg.RunsDir, runID)
}
