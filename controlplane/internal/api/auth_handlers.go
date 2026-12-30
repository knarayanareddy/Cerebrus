package api

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

var (
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,64}$`)
)

// loginLimiter is a small in-memory sliding-window limiter for login attempts.
type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string][]time.Time
	max      int
	window   time.Duration
	now      func() time.Time
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{
		attempts: map[string][]time.Time{},
		max:      max,
		window:   window,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

func (l *loginLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.window)
	kept := l.attempts[key][:0]
	for _, t := range l.attempts[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.max {
		l.attempts[key] = kept
		return false
	}
	l.attempts[key] = append(kept, now)
	return true
}

func (l *loginLimiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

var (
	dummyOnce sync.Once
	dummyHash string
)

func getDummyHash() string {
	dummyOnce.Do(func() {
		dummyHash, _ = auth.HashPassword("not-a-real-password-timing-pad")
	})
	return dummyHash
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" || len(req.Username) > 64 || len(req.Password) > 1024 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "username and password are required")
		return
	}
	key := strings.ToLower(req.Username) + "|" + s.clientIP(r)
	if !s.limiter.allow(key) {
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many login attempts; try again later")
		return
	}
	user, err := s.store.GetUserByUsername(r.Context(), req.Username)
	if err != nil {
		_ = auth.VerifyPassword(req.Password, getDummyHash())
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
		return
	}
	if user.Disabled || !auth.VerifyPassword(req.Password, user.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
		return
	}
	if user.MFAEnabled {
		// Do not create a session or reset the password limiter until the second
		// factor is verified. The challenge is short-lived and single-use; it is
		// never logged.
		if !s.mfaIssueLimiter.allow("mfaissue|" + user.UserID) {
			writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many MFA challenges; try again later")
			return
		}
		challenge, expiresAt, err := s.issueMFAChallenge(user.UserID, key)
		if err != nil {
			if errors.Is(err, errMFAChallengeLimit) {
				writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many outstanding MFA challenges")
				return
			}
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create MFA challenge")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"mfa_required": true,
			"challenge":    challenge,
			"expires_at":   expiresAt.Format(time.RFC3339),
		})
		return
	}
	writeSessionLogin(w, r, s, user, key)
}

func writeSessionLogin(w http.ResponseWriter, r *http.Request, s *Server, user store.User, limiterKeys ...string) {
	raw, err := auth.NewSessionToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create session")
		return
	}
	now := s.now()
	sess := store.Session{
		TokenHash: auth.HashToken(raw),
		UserID:    user.UserID,
		CreatedAt: now,
		ExpiresAt: now.Add(12 * time.Hour),
	}
	if err := s.store.CreateSession(r.Context(), sess); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create session")
		return
	}
	for _, key := range limiterKeys {
		if key != "" {
			s.limiter.reset(key)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      raw,
		"token_type": "Bearer",
		"expires_at": sess.ExpiresAt.Format(time.RFC3339),
		"user": map[string]any{
			"user_id": user.UserID, "username": user.Username, "role": user.Role,
			"mfa_enabled": user.MFAEnabled,
		},
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	if !p.IsAPI && p.TokenHash != "" {
		if err := s.store.RevokeSession(r.Context(), p.TokenHash); err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not revoke session")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": p.UserID, "username": p.Username, "role": p.Role,
		"tenant_id": p.TenantID, "auth": map[bool]string{true: "api_token", false: "session"}[p.IsAPI],
	})
}

func publicUser(u store.User) map[string]any {
	return map[string]any{
		"user_id": u.UserID, "username": u.Username, "role": u.Role,
		"created_at": u.CreatedAt.Format(time.RFC3339), "disabled": u.Disabled,
		"mfa_enabled": u.MFAEnabled,
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list users")
		return
	}
	items := make([]map[string]any, 0, len(users))
	for _, u := range users {
		items = append(items, publicUser(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

type createUserRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeJSON(w, r, &req, 8<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if !usernameRe.MatchString(req.Username) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "username must be 3-64 characters of letters, digits, dot, dash, underscore")
		return
	}
	if !auth.ValidRole(req.Role) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "role must be viewer, operator, approver, or admin")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", err.Error())
		return
	}
	if _, err := s.store.GetUserByUsername(r.Context(), req.Username); err == nil {
		writeError(w, http.StatusConflict, "USERNAME_TAKEN", "username already exists")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not hash password")
		return
	}
	id, err := auth.NewUserID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create user id")
		return
	}
	user := store.User{
		UserID: id, Username: req.Username, Role: req.Role,
		PasswordHash: hash, CreatedAt: s.now(),
	}
	if err := s.store.CreateUser(r.Context(), user); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate") || strings.Contains(err.Error(), "23505") {
			writeError(w, http.StatusConflict, "USERNAME_TAKEN", "username already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create user")
		return
	}
	writeJSON(w, http.StatusCreated, publicUser(user))
}

func publicToken(t store.APIToken) map[string]any {
	out := map[string]any{
		"token_id":   auth.TokenIDFromHash(t.TokenHash),
		"name":       t.Name,
		"user_id":    t.UserID,
		"scopes":     nonNil(t.Scopes),
		"created_at": t.CreatedAt.Format(time.RFC3339),
		"revoked_at": nil,
	}
	if t.ExpiresAt != nil {
		out["expires_at"] = t.ExpiresAt.Format(time.RFC3339)
	}
	if t.RevokedAt != nil {
		out["revoked_at"] = t.RevokedAt.Format(time.RFC3339)
	}
	return out
}

func nonNil(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	userID := p.UserID
	if requested := r.URL.Query().Get("user_id"); requested != "" {
		if requested != p.UserID && p.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "only admins can list another user's tokens")
			return
		}
		userID = requested
	}
	tokens, err := s.store.ListAPITokens(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list tokens")
		return
	}
	items := make([]map[string]any, 0, len(tokens))
	for _, t := range tokens {
		items = append(items, publicToken(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

type createTokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays *int     `json:"expires_in_days"`
	UserID        string   `json:"user_id"`
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	var req createTokenRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 80 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "token name is required (max 80 characters)")
		return
	}
	targetID := p.UserID
	if req.UserID != "" && req.UserID != p.UserID {
		if p.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "only admins can create tokens for another user")
			return
		}
		targetID = req.UserID
	}
	targetUser, err := s.store.GetUserByID(r.Context(), targetID)
	if err != nil {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "target user not found")
		return
	}
	// Only admins may select a tenant in token scopes. Non-admins (viewer,
	// operator, approver) can only mint role-reducing tokens for their own
	// tenant; otherwise any authenticated user could escape the tenant filter.
	if p.Role != auth.RoleAdmin {
		for _, rawScope := range req.Scopes {
			if strings.HasPrefix(strings.TrimSpace(rawScope), "tenant:") {
				writeError(w, http.StatusForbidden, "FORBIDDEN", "only admins can select a tenant in token scopes")
				return
			}
		}
	}
	if _, _, err := auth.EffectiveRole(targetUser.Role, req.Scopes); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_SCOPE", err.Error())
		return
	}
	days := 30
	if req.ExpiresInDays != nil {
		days = *req.ExpiresInDays
	}
	if days < 1 || days > 365 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "expires_in_days must be between 1 and 365")
		return
	}
	raw, id, err := auth.NewAPIToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create token")
		return
	}
	now := s.now()
	exp := now.Add(time.Duration(days) * 24 * time.Hour)
	tok := store.APIToken{
		ID: id, TokenHash: auth.HashToken(raw), UserID: targetUser.UserID,
		Name: req.Name, Scopes: nonNil(req.Scopes), CreatedAt: now, ExpiresAt: &exp,
	}
	if err := s.store.CreateAPIToken(r.Context(), tok); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not store token")
		return
	}
	out := publicToken(tok)
	out["token"] = raw // returned exactly once
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if !strings.HasPrefix(id, "tok_") {
		writeError(w, http.StatusNotFound, "TOKEN_NOT_FOUND", "token not found")
		return
	}
	owner := p.UserID
	if p.Role == auth.RoleAdmin {
		owner = ""
	}
	if err := s.store.RevokeAPIToken(r.Context(), id, owner); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "TOKEN_NOT_FOUND", "token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not revoke token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token_id": id})
}
