package api

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

func sseRequest(t *testing.T, env *testEnv, path, bearer string) (*http.Response, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	req, err := http.NewRequestWithContext(ctx, "GET", env.http.URL+path, nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := env.http.Client().Do(req)
	if err != nil {
		cancel()
		t.Fatalf("sse request %s: %v", path, err)
	}
	return resp, cancel
}

func readSSEFrame(t *testing.T, resp *http.Response) string {
	t.Helper()
	reader := bufio.NewReader(resp.Body)
	for {
		var lines []string
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("sse read: %v (got %q)", err, strings.Join(lines, ""))
			}
			line = strings.TrimRight(line, "\r\n")
			lines = append(lines, line)
			if line == "" && len(lines) > 1 {
				break
			}
		}
		frame := strings.Join(lines, "\n")
		if strings.Contains(frame, "data:") {
			return frame
		}
	}
}

func TestMFATOTPEnrollLoginReplayAndDisable(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now().UTC().Add(time.Second)
	env.srv.SetClock(func() time.Time { return now })
	step := func(offset int64) int64 { return now.Unix()/auth.TOTPPeriodSeconds + offset }
	codeAt := func(secret string, offset int64) string {
		t.Helper()
		code, err := auth.TOTPCodeAt(secret, step(offset))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}

	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "alice", "password": "alice-password-123", "role": "operator",
	})
	created := decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("create user: %d %v", resp.StatusCode, created)
	}
	userID := created["user_id"].(string)
	if _, leaked := created["mfa_secret"]; leaked {
		t.Fatal("user response leaked mfa_secret")
	}
	aliceToken := env.login("alice", "alice-password-123")

	// Enroll and confirm with a valid TOTP code.
	resp = env.do("POST", "/api/v1/users/"+userID+"/mfa/enroll", aliceToken, nil)
	enroll := decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("enroll: %d %v", resp.StatusCode, enroll)
	}
	secret := enroll["secret"].(string)
	if enroll["provisioning_uri"].(string)[:15] != "otpauth://totp/" {
		t.Fatalf("bad provisioning uri: %v", enroll)
	}
	resp = env.do("POST", "/api/v1/users/"+userID+"/mfa/confirm", aliceToken, map[string]string{
		"code": codeAt(secret, 0),
	})
	confirm := decodeBody(t, resp)
	if resp.StatusCode != 200 || confirm["mfa_enabled"] != true {
		t.Fatalf("confirm: %d %v", resp.StatusCode, confirm)
	}
	// Stored MFA state is encrypted at rest (never the plaintext seed).
	storedUser, err := env.st.GetUserByID(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	if storedUser.MFASecret == secret || !strings.HasPrefix(storedUser.MFASecret, "enc:v1:") {
		t.Fatalf("MFA secret is not encrypted at rest")
	}
	// Listing users must not expose the secret.
	usersResp := env.do("GET", "/api/v1/users", env.token, nil)
	users := decodeBody(t, usersResp)
	if strings.Contains(fmt.Sprint(users), secret) {
		t.Fatal("secret leaked in user list")
	}

	// Password login now returns a single-use challenge, not a session.
	now = now.Add(30 * time.Second)
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "alice", "password": "alice-password-123",
	})
	login := decodeBody(t, resp)
	if resp.StatusCode != http.StatusAccepted || login["mfa_required"] != true {
		t.Fatalf("mfa login step 1: %d %v", resp.StatusCode, login)
	}
	if _, hasToken := login["token"]; hasToken {
		t.Fatal("session token issued before MFA verification")
	}
	challenge := login["challenge"].(string)
	// Wrong code fails and consumes the challenge.
	resp = env.do("POST", "/api/v1/auth/mfa", "", map[string]string{"challenge": challenge, "code": "000000"})
	body := decodeBody(t, resp)
	if resp.StatusCode != 401 || body["error"].(map[string]any)["code"] != "MFA_INVALID_CODE" {
		t.Fatalf("wrong code: %d %v", resp.StatusCode, body)
	}
	resp = env.do("POST", "/api/v1/auth/mfa", "", map[string]string{"challenge": challenge, "code": codeAt(secret, 0)})
	decodeBody(t, resp)
	if resp.StatusCode != 401 {
		t.Fatalf("reused challenge: %d", resp.StatusCode)
	}

	// Fresh challenge + valid code succeeds.
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "alice", "password": "alice-password-123",
	})
	challenge = decodeBody(t, resp)["challenge"].(string)
	resp = env.do("POST", "/api/v1/auth/mfa", "", map[string]string{
		"challenge": challenge, "code": codeAt(secret, 0),
	})
	session := decodeBody(t, resp)
	if resp.StatusCode != 200 || session["token"] == nil {
		t.Fatalf("mfa login: %d %v", resp.StatusCode, session)
	}
	aliceToken = session["token"].(string)

	// Replaying the same TOTP code with a new challenge fails.
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "alice", "password": "alice-password-123",
	})
	challenge = decodeBody(t, resp)["challenge"].(string)
	resp = env.do("POST", "/api/v1/auth/mfa", "", map[string]string{
		"challenge": challenge, "code": codeAt(secret, 0),
	})
	body = decodeBody(t, resp)
	if resp.StatusCode != 401 || body["error"].(map[string]any)["code"] != "MFA_INVALID_CODE" {
		t.Fatalf("replayed code: %d %v", resp.StatusCode, body)
	}

	// Disable MFA with a fresh code; a plain login then succeeds without MFA.
	now = now.Add(30 * time.Second)
	resp = env.do("DELETE", "/api/v1/users/"+userID+"/mfa", aliceToken, map[string]string{
		"code": codeAt(secret, 0),
	})
	body = decodeBody(t, resp)
	if resp.StatusCode != 200 || body["mfa_enabled"] != false {
		t.Fatalf("disable mfa: %d %v", resp.StatusCode, body)
	}
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "alice", "password": "alice-password-123",
	})
	body = decodeBody(t, resp)
	if resp.StatusCode != 200 || body["token"] == nil {
		t.Fatalf("plain login after disable: %d %v", resp.StatusCode, body)
	}
}

func TestMFAChallengeExpiresAndAuthorization(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now().UTC().Add(time.Second)
	env.srv.SetClock(func() time.Time { return now })
	env.srv.cfg.MFAChallengeTTL = time.Second
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "bob", "password": "bob-password-1234", "role": "viewer",
	})
	bobID := decodeBody(t, resp)["user_id"].(string)
	if resp := env.do("POST", "/api/v1/users/"+bobID+"/mfa/enroll", env.token, nil); resp.StatusCode != 200 {
		t.Fatalf("admin enroll: %d", resp.StatusCode)
	}
	// A non-admin user cannot enroll or confirm another user's MFA.
	viewerToken := env.login("bob", "bob-password-1234")
	resp = env.do("POST", "/api/v1/users/usr_admin/mfa/enroll", viewerToken, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("viewer enrolled admin MFA: %d", resp.StatusCode)
	}
	// Complete enrollment for bob and check challenge expiry.
	resp = env.do("POST", "/api/v1/users/"+bobID+"/mfa/enroll", env.token, nil)
	secret := decodeBody(t, resp)["secret"].(string)
	code, _ := auth.TOTPCodeAt(secret, now.Unix()/auth.TOTPPeriodSeconds)
	if resp := env.do("POST", "/api/v1/users/"+bobID+"/mfa/confirm", env.token, map[string]string{"code": code}); resp.StatusCode != 200 {
		t.Fatalf("confirm: %d", resp.StatusCode)
	}
	now = now.Add(30 * time.Second)
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{
		"username": "bob", "password": "bob-password-1234",
	})
	challenge := decodeBody(t, resp)["challenge"].(string)
	now = now.Add(2 * time.Second)
	code, _ = auth.TOTPCodeAt(secret, now.Unix()/auth.TOTPPeriodSeconds)
	resp = env.do("POST", "/api/v1/auth/mfa", "", map[string]string{"challenge": challenge, "code": code})
	body := decodeBody(t, resp)
	if resp.StatusCode != 401 || body["error"].(map[string]any)["code"] != "MFA_CHALLENGE_INVALID" {
		t.Fatalf("expired challenge: %d %v", resp.StatusCode, body)
	}
}

func TestSSETicketsBindTenantEngagementAndExpire(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now().UTC().Add(time.Second)
	env.srv.SetClock(func() time.Time { return now })
	env.seedEngagement("eng_lab")
	env.st.PutDoc("engagements", "eng_other", "tenant-b", "eng_other", map[string]any{
		"engagement_id": "eng_other", "name": "Other Tenant", "tenant_id": "tenant-b",
	})
	resp := env.do("POST", "/api/v1/tokens", env.token, map[string]any{
		"name": "tenant-b", "scopes": []string{"tenant:tenant-b"},
	})
	tbToken := decodeBody(t, resp)["token"].(string)

	// Tenant-b cannot mint a ticket for the default tenant's engagement.
	resp = env.do("POST", "/api/v1/events/ticket", tbToken, map[string]any{"engagement_id": "eng_lab"})
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("cross-tenant ticket mint: %d", resp.StatusCode)
	}

	// Events for both tenants.
	env.st.AppendEvent(store.Event{TenantID: "default", EngagementID: "eng_lab", Type: "default.event",
		JSON: map[string]any{"event_id": "evt_default", "type": "default.event", "marker": "default-only"}})
	tbEvent := env.st.AppendEvent(store.Event{TenantID: "tenant-b", EngagementID: "eng_other", Type: "tenant.event",
		JSON: map[string]any{"event_id": "evt_tb", "type": "tenant.event", "marker": "tb-only"}})
	_ = tbEvent

	mint := func(token string, engagement string) string {
		t.Helper()
		r := env.do("POST", "/api/v1/events/ticket", token, map[string]any{"engagement_id": engagement})
		b := decodeBody(t, r)
		if r.StatusCode != 201 {
			t.Fatalf("mint ticket: %d %v", r.StatusCode, b)
		}
		return b["ticket"].(string)
	}
	// Ticket is bound to its engagement and consumed on mismatch.
	ticket := mint(tbToken, "eng_other")
	resp, cancel := sseRequest(t, env, "/api/v1/events/stream?engagement_id=eng_lab&ticket="+ticket, "")
	cancel()
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("wrong engagement ticket: %d", resp.StatusCode)
	}
	resp, cancel = sseRequest(t, env, "/api/v1/events/stream?engagement_id=eng_other&ticket="+ticket, "")
	cancel()
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("consumed ticket accepted: %d", resp.StatusCode)
	}

	// A tenant-b ticket streams only tenant-b events.
	ticket = mint(tbToken, "eng_other")
	resp, cancel = sseRequest(t, env, "/api/v1/events/stream?engagement_id=eng_other&ticket="+ticket, "")
	if resp.StatusCode != 200 {
		resp.Body.Close()
		cancel()
		t.Fatalf("stream status: %d", resp.StatusCode)
	}
	frame := readSSEFrame(t, resp)
	cancel()
	resp.Body.Close()
	if !strings.Contains(frame, "tb-only") || strings.Contains(frame, "default-only") {
		t.Fatalf("tenant stream frame: %s", frame)
	}

	// Expiry.
	ticket = mint(env.token, "eng_lab")
	now = now.Add(31 * time.Second)
	resp, cancel = sseRequest(t, env, "/api/v1/events/stream?engagement_id=eng_lab&ticket="+ticket, "")
	cancel()
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("expired ticket: %d", resp.StatusCode)
	}

	// Authorization header is still accepted for non-browser clients.
	resp, cancel = sseRequest(t, env, "/api/v1/events/stream?engagement_id=eng_lab", env.token)
	if resp.StatusCode != 200 {
		resp.Body.Close()
		cancel()
		t.Fatalf("bearer stream: %d", resp.StatusCode)
	}
	frame = readSSEFrame(t, resp)
	cancel()
	resp.Body.Close()
	if !strings.Contains(frame, "default-only") {
		t.Fatalf("bearer stream frame: %s", frame)
	}
}

func TestCrossTenantRESTGraphQLAndJobs(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.st.PutDoc("engagements", "eng_other", "tenant-b", "eng_other", map[string]any{
		"engagement_id": "eng_other", "name": "Other", "tenant_id": "tenant-b", "status": "ACTIVE",
	})
	seed := func(collection, id, tenant, engagement string, doc map[string]any) {
		env.st.PutDoc(collection, id, tenant, engagement, doc)
	}
	seed("runs", "run_other", "tenant-b", "eng_other", map[string]any{"run_id": "run_other", "status": "COMPLETED"})
	seed("findings", "fnd_other", "tenant-b", "eng_other", map[string]any{"finding_id": "fnd_other", "status": "VALIDATED", "severity": "high"})
	seed("remediations", "rem_other", "tenant-b", "eng_other", map[string]any{"remediation_id": "rem_other", "status": "VERIFIED"})
	seed("actions", "act_other", "tenant-b", "eng_other", map[string]any{"id": "act_other", "tool": "code.scan", "outcome": "executed"})
	seed("approvals", "apr_other", "tenant-b", "eng_other", map[string]any{"approval_id": "apr_other"})
	seed("coverage", "cov_other", "tenant-b", "eng_other", map[string]any{"asset": "repo:local/other"})
	seed("runs", "run_lab", "default", "eng_lab", map[string]any{"run_id": "run_lab", "status": "COMPLETED"})
	seed("findings", "fnd_lab", "default", "eng_lab", map[string]any{"finding_id": "fnd_lab", "status": "VALIDATED", "severity": "low"})
	if err := env.st.EnqueueJob(context.Background(), store.Job{JobID: "job_tenant_b", Kind: "run", TenantID: "tenant-b", EngagementID: "eng_other",
		Payload: map[string]any{"secret": "tb"}, Status: "FAILED"}); err != nil {
		t.Fatal(err)
	}

	resp := env.do("POST", "/api/v1/tokens", env.token, map[string]any{
		"name": "tenant-b", "scopes": []string{"tenant:tenant-b"},
	})
	tbToken := decodeBody(t, resp)["token"].(string)

	// Default admin cannot read tenant-b objects or lists.
	for _, path := range []string{
		"/api/v1/engagements/eng_other", "/api/v1/runs/run_other", "/api/v1/findings/fnd_other",
		"/api/v1/remediations/rem_other", "/api/v1/jobs/job_tenant_b",
		"/api/v1/engagements/eng_other/graph", "/api/v1/engagements/eng_other/coverage",
	} {
		r := env.do("GET", path, env.token, nil)
		decodeBody(t, r)
		if r.StatusCode != 404 {
			t.Fatalf("admin read %s: %d", path, r.StatusCode)
		}
	}
	for _, path := range []string{
		"/api/v1/engagements", "/api/v1/runs", "/api/v1/findings", "/api/v1/remediations",
		"/api/v1/actions", "/api/v1/approvals", "/api/v1/events",
	} {
		r := env.do("GET", path, env.token, nil)
		body := decodeBody(t, r)
		if strings.Contains(fmt.Sprint(body), "other") || strings.Contains(fmt.Sprint(body), "tenant_b") {
			t.Fatalf("admin list %s leaked tenant-b: %v", path, body)
		}
	}
	// Tenant-b cannot read default objects.
	for _, path := range []string{
		"/api/v1/engagements/eng_lab", "/api/v1/runs/run_lab", "/api/v1/findings/fnd_lab",
		"/api/v1/engagements/eng_lab/graph", "/api/v1/engagements/eng_lab/coverage",
	} {
		r := env.do("GET", path, tbToken, nil)
		decodeBody(t, r)
		if r.StatusCode != 404 {
			t.Fatalf("tenant-b read %s: %d", path, r.StatusCode)
		}
	}
	// Tenant-b cannot retry another tenant's job.
	r := env.do("POST", "/api/v1/jobs/job_tenant_b/retry", env.token, map[string]any{})
	decodeBody(t, r)
	if r.StatusCode != 404 {
		t.Fatalf("cross-tenant retry: %d", r.StatusCode)
	}

	// GraphQL filters the same way for every query.
	qOther := `{ engagement(id: "eng_other") findings(engagementId: "eng_other") runs(engagementId: "eng_other") graph(engagementId: "eng_other") summary(engagementId: "eng_other") }`
	r = env.do("POST", "/api/v1/graphql", env.token, map[string]any{"query": qOther})
	body := decodeBody(t, r)
	if _, hasErrors := body["errors"]; !hasErrors {
		t.Fatalf("admin graphql other tenant should error: %v", body)
	}
	qLab := `{ engagement(id: "eng_lab") findings(engagementId: "eng_lab") runs(engagementId: "eng_lab") graph(engagementId: "eng_lab") summary(engagementId: "eng_lab") }`
	r = env.do("POST", "/api/v1/graphql", tbToken, map[string]any{"query": qLab})
	body = decodeBody(t, r)
	if _, hasErrors := body["errors"]; !hasErrors {
		t.Fatalf("tenant-b graphql default tenant should error: %v", body)
	}
	r = env.do("POST", "/api/v1/graphql", tbToken, map[string]any{"query": qOther})
	body = decodeBody(t, r)
	if _, hasErrors := body["errors"]; hasErrors {
		t.Fatalf("tenant-b graphql own tenant: %v", body)
	}
	data := body["data"].(map[string]any)
	if !strings.Contains(fmt.Sprint(data["summary"]), "eng_other") {
		t.Fatalf("tenant-b summary: %v", data["summary"])
	}
}

func TestMetricsRequireAdminOrMetricsToken(t *testing.T) {
	env := newTestEnv(t)
	// Admin session works when no dedicated metrics token is configured.
	resp := env.do("GET", "/metrics", env.token, nil)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("admin metrics without metrics token: %d", resp.StatusCode)
	}
	// With a dedicated token configured, both the metrics token and an admin
	// bearer token work; anonymous and wrong tokens fail closed.
	env.srv.cfg.MetricsToken = "metrics-token-for-tests"
	for _, tc := range []struct {
		name, token string
		want        int
	}{
		{"metrics token", "metrics-token-for-tests", 200},
		{"admin token", env.token, 200},
		{"wrong token", "not-the-token", 401},
		{"anonymous", "", 401},
	} {
		req, err := http.NewRequest("GET", env.http.URL+"/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		resp, err := env.http.Client().Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
}
