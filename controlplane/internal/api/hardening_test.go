package api

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

func TestTOTPStoredEncryptedAndRequiresKey(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now().UTC().Add(time.Second)
	env.srv.SetClock(func() time.Time { return now })
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "cryptouser", "password": "cryptouser-password-123", "role": "viewer",
	})
	created := decodeBody(t, resp)
	userID := created["user_id"].(string)
	userToken := env.login("cryptouser", "cryptouser-password-123")
	resp = env.do("POST", "/api/v1/users/"+userID+"/mfa/enroll", userToken, nil)
	enroll := decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("enroll: %d %v", resp.StatusCode, enroll)
	}
	secret := enroll["secret"].(string)
	user, err := env.st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if user.MFASecret == secret || !strings.HasPrefix(user.MFASecret, "enc:v1:") {
		t.Fatal("stored TOTP seed must be encrypted")
	}
	if _, err := auth.DecryptMFASecret([]byte("ffffffffffffffffffffffffffffffff"), user.MFASecret); err == nil {
		t.Fatal("wrong MFA key must not decrypt stored seed")
	}

	// Without an operator key, enrollment fails closed.
	noKeyCfg := DefaultConfig()
	noKeyCfg.RunsDir = t.TempDir()
	noKeyCfg.ConsoleDir = t.TempDir()
	noKeyStore := store.NewMemoryStore()
	noKeySrv := New(noKeyStore, noKeyCfg)
	noKeySrv.SetLogger(env.srv.logger)
	noKeyHTTP := httptest.NewServer(noKeySrv.Handler())
	t.Cleanup(noKeyHTTP.Close)
	noKeyEnv := &testEnv{t: t, srv: noKeySrv, st: noKeyStore, http: noKeyHTTP, dir: t.TempDir()}
	if err := noKeyStore.CreateUser(context.Background(), store.User{
		UserID: "usr_nokey", Username: "nokey", Role: auth.RoleAdmin,
		PasswordHash: user.PasswordHash, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	sessRaw, err := auth.NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := noKeyStore.CreateSession(context.Background(), store.Session{
		TokenHash: auth.HashToken(sessRaw), UserID: "usr_nokey",
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	resp = noKeyEnv.do("POST", "/api/v1/users/usr_nokey/mfa/enroll", sessRaw, nil)
	body := decodeBody(t, resp)
	if resp.StatusCode != http.StatusServiceUnavailable || body["error"].(map[string]any)["code"] != "MFA_KEY_NOT_CONFIGURED" {
		t.Fatalf("missing MFA key must fail closed: %d %v", resp.StatusCode, body)
	}
}

func TestTicketsAndChallengesAreBounded(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.srv.cfg.MaxStreamTicketsPerPrincipal = 2
	for i := 0; i < 2; i++ {
		resp := env.do("POST", "/api/v1/events/ticket", env.token, map[string]any{"engagement_id": "eng_lab"})
		decodeBody(t, resp)
		if resp.StatusCode != 201 {
			t.Fatalf("ticket %d: %d", i, resp.StatusCode)
		}
	}
	resp := env.do("POST", "/api/v1/events/ticket", env.token, map[string]any{"engagement_id": "eng_lab"})
	body := decodeBody(t, resp)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("ticket cap not enforced: %d %v", resp.StatusCode, body)
	}
	// Expired tickets are cleaned up and no longer count toward the cap.
	env.srv.now = func() time.Time { return time.Now().UTC().Add(31 * time.Second) }
	resp = env.do("POST", "/api/v1/events/ticket", env.token, map[string]any{"engagement_id": "eng_lab"})
	decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("expired tickets should free capacity: %d", resp.StatusCode)
	}
}

func TestMFAChallengeCapsAndLimiterNotResetBeforeMFA(t *testing.T) {
	env := newTestEnv(t)
	env.srv.cfg.MaxMFAChallengesPerUser = 2
	now := time.Now().UTC().Add(time.Second)
	env.srv.SetClock(func() time.Time { return now })
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "capuser", "password": "capuser-password-123", "role": "viewer",
	})
	userID := decodeBody(t, resp)["user_id"].(string)
	userToken := env.login("capuser", "capuser-password-123")
	resp = env.do("POST", "/api/v1/users/"+userID+"/mfa/enroll", userToken, nil)
	secret := decodeBody(t, resp)["secret"].(string)
	code, _ := auth.TOTPCodeAt(secret, now.Unix()/auth.TOTPPeriodSeconds)
	if resp := env.do("POST", "/api/v1/users/"+userID+"/mfa/confirm", userToken, map[string]string{"code": code}); resp.StatusCode != 200 {
		t.Fatalf("confirm: %d", resp.StatusCode)
	}
	now = now.Add(30 * time.Second)
	for i := 0; i < 2; i++ {
		resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{
			"username": "capuser", "password": "capuser-password-123",
		})
		decodeBody(t, resp)
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("challenge %d: %d", i, resp.StatusCode)
		}
	}
	env.srv.mfaIssueLimiter = newLoginLimiter(100, time.Minute)
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "capuser", "password": "capuser-password-123",
	})
	body := decodeBody(t, resp)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("challenge cap not enforced: %d %v", resp.StatusCode, body)
	}
}

func TestRandomnessFailureFailsClosedForTicketsAndChallenges(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	old := randRead
	randRead = func([]byte) (int, error) { return 0, errors.New("rng down") }
	t.Cleanup(func() { randRead = old })
	resp := env.do("POST", "/api/v1/events/ticket", env.token, map[string]any{"engagement_id": "eng_lab"})
	decodeBody(t, resp)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("ticket randomness failure must fail closed: %d", resp.StatusCode)
	}
	if len(env.srv.streamTickets) != 0 {
		t.Fatal("no ticket may be stored when randomness fails")
	}
	_, _, err := env.srv.issueMFAChallenge("usr_admin", "admin|127.0.0.1")
	if err == nil {
		t.Fatal("challenge issuance must fail when randomness fails")
	}
	if len(env.srv.mfaChallenges) != 0 {
		t.Fatal("no challenge may be stored when randomness fails")
	}
	if id, err := randomID("job_", 12); err == nil || id != "" {
		t.Fatalf("randomID must fail closed: %q %v", id, err)
	}
}

func TestTrustedProxyClientIPHandling(t *testing.T) {
	env := newTestEnv(t)
	req := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewBufferString("{}"))
	req.RemoteAddr = "203.0.113.9:12345"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := env.srv.clientIP(req); got != "203.0.113.9" {
		t.Fatalf("untrusted XFF accepted: %q", got)
	}
	env.srv.trustedProxies = parseTrustedProxies([]string{"10.0.0.0/8"})
	req.RemoteAddr = "10.0.0.5:12345"
	req.Header.Set("X-Forwarded-For", "198.51.100.1, 198.51.100.7, 10.0.0.9")
	if got := env.srv.clientIP(req); got != "198.51.100.7" {
		t.Fatalf("wrong client hop: %q", got)
	}
	req.Header.Set("X-Forwarded-For", "198.51.100.7, not-an-ip")
	if got := env.srv.clientIP(req); got != "10.0.0.5" {
		t.Fatalf("malformed XFF must fall back: %q", got)
	}
	req.Header.Set("X-Forwarded-For", strings.Repeat("198.51.100.7,", 20))
	if got := env.srv.clientIP(req); got != "10.0.0.5" {
		t.Fatalf("oversized XFF must fall back: %q", got)
	}
	if len(parseTrustedProxies([]string{"bad-cidr"})) != 0 {
		t.Fatal("invalid trusted proxy CIDR must be ignored")
	}

	// Behind a trusted loopback proxy, per-client rate-limit buckets stay
	// separate instead of collapsing to the proxy address.
	env.srv.trustedProxies = parseTrustedProxies([]string{"127.0.0.1/32"})
	env.srv.limiter = newLoginLimiter(1, time.Minute)
	client := env.http.Client()
	post := func(forwarded string) int {
		body := strings.NewReader(`{"username":"admin","password":"wrong-password-xxx"}`)
		r, err := http.NewRequest("POST", env.http.URL+"/api/v1/auth/login", body)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Forwarded-For", forwarded)
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("198.51.100.20"); code != 401 {
		t.Fatalf("first client: %d", code)
	}
	if code := post("198.51.100.21"); code != 401 {
		t.Fatalf("second client should have a separate bucket: %d", code)
	}
	if code := post("198.51.100.21"); code != 429 {
		t.Fatalf("same client should be rate limited: %d", code)
	}
}

func TestMFAConfirmAndDisableReplayIsRejected(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now().UTC().Add(time.Second)
	env.srv.SetClock(func() time.Time { return now })
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "replayuser", "password": "replayuser-password-123", "role": "viewer",
	})
	userID := decodeBody(t, resp)["user_id"].(string)
	userToken := env.login("replayuser", "replayuser-password-123")
	resp = env.do("POST", "/api/v1/users/"+userID+"/mfa/enroll", userToken, nil)
	secret := decodeBody(t, resp)["secret"].(string)

	step := now.Unix() / auth.TOTPPeriodSeconds
	code, codeErr := auth.TOTPCodeAt(secret, step)
	if codeErr != nil {
		t.Fatal(codeErr)
	}
	resp = env.do("POST", "/api/v1/users/"+userID+"/mfa/confirm", userToken, map[string]string{"code": code})
	if resp.StatusCode != 200 {
		t.Fatalf("confirm: %d %v", resp.StatusCode, decodeBody(t, resp))
	}
	before, err := env.st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if !before.MFAEnabled || before.MFALastStep != step {
		t.Fatalf("confirm state: enabled=%v step=%d", before.MFAEnabled, before.MFALastStep)
	}
	// Replaying the confirm request after success is rejected with 409
	// MFA_ALREADY_ENABLED (the state guard runs before code verification) and
	// must not alter the enabled state or step.
	resp = env.do("POST", "/api/v1/users/"+userID+"/mfa/confirm", userToken, map[string]string{"code": code})
	body := decodeBody(t, resp)
	if resp.StatusCode != http.StatusConflict || body["error"].(map[string]any)["code"] != "MFA_ALREADY_ENABLED" {
		t.Fatalf("confirm replay: %d %v", resp.StatusCode, body)
	}
	after, err := env.st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if !after.MFAEnabled || after.MFALastStep != before.MFALastStep || after.MFASecret != before.MFASecret {
		t.Fatal("confirm replay changed MFA state")
	}
	// The atomic step guard also rejects reuse of an already-used code step.
	advanced, err := env.st.AdvanceUserMFAStep(context.Background(), userID, step)
	if err != nil {
		t.Fatal(err)
	}
	if advanced {
		t.Fatal("atomic MFA step guard accepted a replayed step")
	}

	now = now.Add(30 * time.Second)
	disableCode, _ := auth.TOTPCodeAt(secret, now.Unix()/auth.TOTPPeriodSeconds)
	resp = env.do("DELETE", "/api/v1/users/"+userID+"/mfa", userToken, map[string]string{"code": disableCode})
	if resp.StatusCode != 200 {
		t.Fatalf("disable: %d %v", resp.StatusCode, decodeBody(t, resp))
	}
	disabled, err := env.st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if disabled.MFAEnabled || disabled.MFASecret != "" {
		t.Fatal("disable did not clear MFA state")
	}
	// Replaying the disable request is rejected with 409 MFA_NOT_ENABLED and
	// must not change state a second time.
	resp = env.do("DELETE", "/api/v1/users/"+userID+"/mfa", userToken, map[string]string{"code": disableCode})
	body = decodeBody(t, resp)
	if resp.StatusCode != http.StatusConflict || body["error"].(map[string]any)["code"] != "MFA_NOT_ENABLED" {
		t.Fatalf("disable replay: %d %v", resp.StatusCode, body)
	}
	stillDisabled, err := env.st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if stillDisabled.MFAEnabled || stillDisabled.MFASecret != "" {
		t.Fatal("disable replay changed MFA state")
	}
}
