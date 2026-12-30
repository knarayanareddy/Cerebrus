package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

var errMFAChallengeLimit = errors.New("MFA challenge limit reached")

// mfaChallenge is a short-lived, single-use second-factor challenge issued
// after a correct password for a user with MFA enabled.
type mfaChallenge struct {
	UserID    string
	LoginKey  string
	ExpiresAt time.Time
}

func (s *Server) cleanupMFAChallengesLocked(now time.Time) {
	for key, challenge := range s.mfaChallenges {
		if !now.Before(challenge.ExpiresAt) {
			delete(s.mfaChallenges, key)
		}
	}
}

func (s *Server) issueMFAChallenge(userID, loginKey string) (string, time.Time, error) {
	now := s.now()
	expiresAt := now.Add(s.cfg.MFAChallengeTTL)
	raw, err := randomID("aegis_mfa_", 24)
	if err != nil {
		return "", time.Time{}, err
	}
	key := auth.HashToken(raw)
	s.mfaMu.Lock()
	defer s.mfaMu.Unlock()
	s.cleanupMFAChallengesLocked(now)
	if len(s.mfaChallenges) >= s.cfg.MaxMFAChallengesTotal {
		return "", time.Time{}, errMFAChallengeLimit
	}
	perUser := 0
	for _, existing := range s.mfaChallenges {
		if existing.UserID == userID {
			perUser++
		}
	}
	if perUser >= s.cfg.MaxMFAChallengesPerUser {
		return "", time.Time{}, errMFAChallengeLimit
	}
	s.mfaChallenges[key] = mfaChallenge{UserID: userID, LoginKey: loginKey, ExpiresAt: expiresAt}
	return raw, expiresAt, nil
}

func (s *Server) consumeMFAChallenge(raw string) (mfaChallenge, bool) {
	now := s.now()
	key := auth.HashToken(raw)
	s.mfaMu.Lock()
	defer s.mfaMu.Unlock()
	s.cleanupMFAChallengesLocked(now)
	challenge, ok := s.mfaChallenges[key]
	if !ok {
		return mfaChallenge{}, false
	}
	delete(s.mfaChallenges, key)
	if !now.Before(challenge.ExpiresAt) {
		return mfaChallenge{}, false
	}
	return challenge, true
}

func canManageMFA(p auth.Principal, userID string) bool {
	return p.UserID == userID || p.Role == auth.RoleAdmin
}

func (s *Server) mfaKeyConfigured() bool {
	return len(s.cfg.MFAKey) == auth.MFAKeyBytes
}

// mfaSecretPlaintext decrypts a stored, encrypted TOTP seed. Plaintext or
// malformed stored values fail closed.
func (s *Server) mfaSecretPlaintext(stored string) (string, bool, error) {
	if !s.mfaKeyConfigured() {
		return "", false, nil
	}
	plain, err := auth.DecryptMFASecret(s.cfg.MFAKey, stored)
	if err != nil {
		return "", true, err
	}
	return plain, true, nil
}

type mfaCodeRequest struct {
	Code string `json:"code"`
}

type mfaChallengeRequest struct {
	Challenge string `json:"challenge"`
	Code      string `json:"code"`
}

// handleMFAChallenge completes a login that required a second factor.
func (s *Server) handleMFAChallenge(w http.ResponseWriter, r *http.Request) {
	var req mfaChallengeRequest
	if err := decodeJSON(w, r, &req, 8<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Challenge = strings.TrimSpace(req.Challenge)
	req.Code = strings.TrimSpace(req.Code)
	if req.Challenge == "" || len(req.Challenge) > 256 || len(req.Code) != auth.TOTPDigits {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "challenge and a six-digit code are required")
		return
	}
	key := "mfa|" + s.clientIP(r)
	if !s.limiter.allow(key) {
		writeError(w, http.StatusTooManyRequests, "RATE_LIMITED", "too many MFA attempts; try again later")
		return
	}
	challenge, ok := s.consumeMFAChallenge(req.Challenge)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MFA_CHALLENGE_INVALID", "challenge is invalid, expired, or already used")
		return
	}
	user, err := s.store.GetUserByID(r.Context(), challenge.UserID)
	if err != nil || user.Disabled || !user.MFAEnabled || user.MFASecret == "" {
		writeError(w, http.StatusUnauthorized, "MFA_CHALLENGE_INVALID", "challenge is invalid")
		return
	}
	if !s.mfaKeyConfigured() {
		writeError(w, http.StatusServiceUnavailable, "MFA_KEY_NOT_CONFIGURED", "MFA encryption key is not configured")
		return
	}
	secret, _, err := s.mfaSecretPlaintext(user.MFASecret)
	if err != nil || secret == "" {
		writeError(w, http.StatusUnauthorized, "MFA_CHALLENGE_INVALID", "stored MFA state is invalid")
		return
	}
	step, ok := auth.VerifyTOTP(secret, req.Code, s.now(), user.MFALastStep)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MFA_INVALID_CODE", "invalid or replayed code")
		return
	}
	advanced, err := s.store.AdvanceUserMFAStep(r.Context(), user.UserID, step)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not record MFA use")
		return
	}
	if !advanced {
		writeError(w, http.StatusUnauthorized, "MFA_CODE_REPLAYED", "code was already used")
		return
	}
	writeSessionLogin(w, r, s, user, challenge.LoginKey, key)
}

// handleMFAEnroll starts TOTP enrollment for the caller or, for an admin, for
// another user. The secret is returned once and never logged; only the
// encrypted value is stored.
func (s *Server) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if !canManageMFA(p, id) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "only the user or an admin can enroll MFA")
		return
	}
	if !s.mfaKeyConfigured() {
		writeError(w, http.StatusServiceUnavailable, "MFA_KEY_NOT_CONFIGURED", "MFA encryption key is not configured")
		return
	}
	target, err := s.store.GetUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not read user")
		return
	}
	if target.MFAEnabled {
		writeError(w, http.StatusConflict, "MFA_ALREADY_ENABLED", "MFA is already enabled for this user")
		return
	}
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not create MFA secret")
		return
	}
	encrypted, err := auth.EncryptMFASecret(s.cfg.MFAKey, secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not protect MFA secret")
		return
	}
	if err := s.store.SetUserMFA(r.Context(), target.UserID, encrypted, false, 0); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not store MFA enrollment")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":          target.UserID,
		"mfa_enabled":      false,
		"secret":           secret,
		"provisioning_uri": auth.TOTPProvisioningURI("AEGIS", target.Username, secret),
	})
}

// handleMFAConfirm verifies a code and enables MFA for the enrolled user.
func (s *Server) handleMFAConfirm(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if !canManageMFA(p, id) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "only the user or an admin can confirm MFA")
		return
	}
	var req mfaCodeRequest
	if err := decodeJSON(w, r, &req, 8<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	if len(req.Code) != auth.TOTPDigits {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "a six-digit code is required")
		return
	}
	target, err := s.store.GetUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not read user")
		return
	}
	if target.MFAEnabled {
		writeError(w, http.StatusConflict, "MFA_ALREADY_ENABLED", "MFA is already enabled for this user")
		return
	}
	if target.MFASecret == "" {
		writeError(w, http.StatusConflict, "MFA_NOT_ENROLLED", "start enrollment before confirming")
		return
	}
	if !s.mfaKeyConfigured() {
		writeError(w, http.StatusServiceUnavailable, "MFA_KEY_NOT_CONFIGURED", "MFA encryption key is not configured")
		return
	}
	secret, _, err := s.mfaSecretPlaintext(target.MFASecret)
	if err != nil || secret == "" {
		writeError(w, http.StatusUnauthorized, "MFA_INVALID_CODE", "stored MFA state is invalid")
		return
	}
	step, ok := auth.VerifyTOTP(secret, req.Code, s.now(), target.MFALastStep)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MFA_INVALID_CODE", "invalid or replayed code")
		return
	}
	advanced, err := s.store.AdvanceUserMFAStep(r.Context(), target.UserID, step)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not record MFA use")
		return
	}
	if !advanced {
		writeError(w, http.StatusUnauthorized, "MFA_CODE_REPLAYED", "code was already used")
		return
	}
	if err := s.store.SetUserMFA(r.Context(), target.UserID, target.MFASecret, true, step); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not enable MFA")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":     target.UserID,
		"mfa_enabled": true,
	})
}

// handleMFADisable removes MFA after verifying a fresh code.
func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if !canManageMFA(p, id) {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "only the user or an admin can disable MFA")
		return
	}
	var req mfaCodeRequest
	if err := decodeJSON(w, r, &req, 8<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.Code = strings.TrimSpace(req.Code)
	if len(req.Code) != auth.TOTPDigits {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "a six-digit code is required")
		return
	}
	target, err := s.store.GetUserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "USER_NOT_FOUND", "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not read user")
		return
	}
	if !target.MFAEnabled || target.MFASecret == "" {
		writeError(w, http.StatusConflict, "MFA_NOT_ENABLED", "MFA is not enabled for this user")
		return
	}
	if !s.mfaKeyConfigured() {
		writeError(w, http.StatusServiceUnavailable, "MFA_KEY_NOT_CONFIGURED", "MFA encryption key is not configured")
		return
	}
	secret, _, err := s.mfaSecretPlaintext(target.MFASecret)
	if err != nil || secret == "" {
		writeError(w, http.StatusUnauthorized, "MFA_INVALID_CODE", "stored MFA state is invalid")
		return
	}
	step, ok := auth.VerifyTOTP(secret, req.Code, s.now(), target.MFALastStep)
	if !ok {
		writeError(w, http.StatusUnauthorized, "MFA_INVALID_CODE", "invalid or replayed code")
		return
	}
	advanced, err := s.store.AdvanceUserMFAStep(r.Context(), target.UserID, step)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not record MFA use")
		return
	}
	if !advanced {
		writeError(w, http.StatusUnauthorized, "MFA_CODE_REPLAYED", "code was already used")
		return
	}
	if err := s.store.SetUserMFA(r.Context(), target.UserID, "", false, 0); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not disable MFA")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":     target.UserID,
		"mfa_enabled": false,
	})
}
