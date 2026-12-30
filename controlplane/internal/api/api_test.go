package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

type testEnv struct {
	t     *testing.T
	st    *store.MemoryStore
	srv   *Server
	http  *httptest.Server
	dir   string
	token string // admin session token
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st := store.NewMemoryStore()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.RunsDir = filepath.Join(dir, "runs")
	cfg.ConsoleDir = filepath.Join(dir, "console")
	cfg.SSEPollInterval = 15 * time.Millisecond
	cfg.SSEHeartbeat = 40 * time.Millisecond
	cfg.MFAKey = []byte("0123456789abcdef0123456789abcdef")
	srv := New(st, cfg)
	srv.SetLogger(log.New(io.Discard, "", 0))
	// Bootstrap admin.
	hash, err := auth.HashPassword("admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(context.Background(), store.User{
		UserID: "usr_admin", Username: "admin", Role: auth.RoleAdmin, PasswordHash: hash, CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	env := &testEnv{t: t, st: st, srv: srv, http: ts, dir: dir}
	env.token = env.login("admin", "admin-password-123")
	return env
}

func (e *testEnv) do(method, path, token string, body any) *http.Response {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		switch b := body.(type) {
		case string:
			rdr = strings.NewReader(b)
		default:
			raw, err := json.Marshal(body)
			if err != nil {
				e.t.Fatal(err)
			}
			rdr = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, e.http.URL+path, rdr)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.http.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

func decodeBody(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("response is not JSON (%d): %s", resp.StatusCode, string(raw))
		}
	}
	return out
}

func (e *testEnv) login(username, password string) string {
	e.t.Helper()
	resp := e.do("POST", "/api/v1/auth/login", "", map[string]string{"username": username, "password": password})
	body := decodeBody(e.t, resp)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("login failed: %d %v", resp.StatusCode, body)
	}
	tok, _ := body["token"].(string)
	if tok == "" {
		e.t.Fatal("login returned no token")
	}
	return tok
}

func (e *testEnv) seedEngagement(id string) {
	e.st.PutDoc("engagements", id, "default", id, map[string]any{
		"engagement_id": id, "name": "Lab Engagement", "tenant_id": "default", "status": "ACTIVE",
		"created_at": "2026-12-29T00:00:00.000Z",
	})
}

func TestAuthLoginLogoutAndRateLimit(t *testing.T) {
	env := newTestEnv(t)
	resp := env.do("GET", "/healthz", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("healthz: %d", resp.StatusCode)
	}
	decodeBody(t, resp)
	if resp := env.do("GET", "/api/v1/me", "", nil); resp.StatusCode != 401 {
		t.Fatalf("me without token: %d", resp.StatusCode)
	}
	meResp := env.do("GET", "/api/v1/me", env.token, nil)
	me := decodeBody(t, meResp)
	if me["username"] != "admin" || me["role"] != "admin" {
		t.Fatalf("unexpected me: %v", me)
	}
	// Bad password.
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "wrong-password-xxx"})
	decodeBody(t, resp)
	if resp.StatusCode != 401 {
		t.Fatalf("bad login: %d", resp.StatusCode)
	}
	// Five failures then rate limited even with the right password.
	for i := 0; i < 4; i++ {
		r := env.do("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "wrong-password-xxx"})
		decodeBody(t, r)
		if r.StatusCode != 401 {
			t.Fatalf("attempt %d: %d", i, r.StatusCode)
		}
	}
	resp = env.do("POST", "/api/v1/auth/login", "", map[string]string{"username": "admin", "password": "admin-password-123"})
	body := decodeBody(t, resp)
	if resp.StatusCode != 429 || body["error"].(map[string]any)["code"] != "RATE_LIMITED" {
		t.Fatalf("expected 429 RATE_LIMITED, got %d %v", resp.StatusCode, body)
	}
	// Logout revokes the session.
	resp = env.do("POST", "/api/v1/auth/logout", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if resp := env.do("GET", "/api/v1/me", env.token, nil); resp.StatusCode != 401 {
		t.Fatalf("token should be revoked: %d", resp.StatusCode)
	}
}

func TestRBACAndUsers(t *testing.T) {
	env := newTestEnv(t)
	// Admin creates a viewer.
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "viewer1", "password": "viewer-password-123", "role": "viewer",
	})
	created := decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("create user: %d %v", resp.StatusCode, created)
	}
	if _, leaked := created["password_hash"]; leaked {
		t.Fatal("password hash leaked")
	}
	// Duplicate username -> 409.
	resp = env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "viewer1", "password": "viewer-password-123", "role": "viewer",
	})
	decodeBody(t, resp)
	if resp.StatusCode != 409 {
		t.Fatalf("duplicate user: %d", resp.StatusCode)
	}
	// Weak password and bad role.
	for _, body := range []map[string]string{
		{"username": "viewer2", "password": "short", "role": "viewer"},
		{"username": "viewer3", "password": "long-enough-password", "role": "root"},
	} {
		r := env.do("POST", "/api/v1/users", env.token, body)
		decodeBody(t, r)
		if r.StatusCode != 400 {
			t.Fatalf("expected 400 for %v, got %d", body, r.StatusCode)
		}
	}
	viewerTok := env.login("viewer1", "viewer-password-123")
	if resp := env.do("GET", "/api/v1/engagements", viewerTok, nil); resp.StatusCode != 200 {
		t.Fatalf("viewer read: %d", resp.StatusCode)
	}
	resp = env.do("POST", "/api/v1/runs", viewerTok, map[string]any{"roe": map[string]any{"engagement_id": "eng_lab"}})
	decodeBody(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("viewer run: %d", resp.StatusCode)
	}
	resp = env.do("POST", "/api/v1/users", viewerTok, map[string]string{"username": "x1", "password": "long-enough-password", "role": "viewer"})
	decodeBody(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("viewer create user: %d", resp.StatusCode)
	}
	// Admin lists users without hashes.
	resp = env.do("GET", "/api/v1/users", env.token, nil)
	list := decodeBody(t, resp)
	items := list["items"].([]any)
	if len(items) < 2 {
		t.Fatalf("expected users, got %v", items)
	}
	if _, leaked := items[0].(map[string]any)["password_hash"]; leaked {
		t.Fatal("password hash leaked in list")
	}
}

func TestAPITokens(t *testing.T) {
	env := newTestEnv(t)
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "op1", "password": "operator-password-1", "role": "operator",
	})
	decodeBody(t, resp)
	// Admin creates a viewer-scoped token for op1.
	resp = env.do("POST", "/api/v1/tokens", env.token, map[string]any{
		"name": "readonly", "user_id": "", "scopes": []string{"viewer"}, "expires_in_days": 7,
	})
	created := decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("create token: %d %v", resp.StatusCode, created)
	}
	raw, _ := created["token"].(string)
	if !strings.HasPrefix(raw, "aegis_") {
		t.Fatalf("token not returned once: %v", created)
	}
	if _, hasHash := created["token_hash"]; hasHash {
		t.Fatal("token hash leaked")
	}
	if resp := env.do("GET", "/api/v1/engagements", raw, nil); resp.StatusCode != 200 {
		t.Fatalf("token read: %d", resp.StatusCode)
	}
	resp = env.do("POST", "/api/v1/runs", raw, map[string]any{"roe": map[string]any{"engagement_id": "eng_lab"}})
	decodeBody(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("viewer-scoped token should not run: %d", resp.StatusCode)
	}
	// A token cannot exceed its owning user's role.
	resp = env.do("POST", "/api/v1/tokens", env.token, map[string]any{
		"name": "escalate", "scopes": []string{"admin"},
	})
	body := decodeBody(t, resp)
	_ = body
	// Admin can mint admin-scoped tokens; test viewer-owned escalation separately.
	const viewerID = "usr_viewer_x"
	hash, _ := auth.HashPassword("viewer-password-123")
	_ = env.st.CreateUser(context.Background(), store.User{UserID: viewerID, Username: "viewerx", Role: auth.RoleViewer, PasswordHash: hash, CreatedAt: time.Now().UTC()})
	viewerTok := env.login("viewerx", "viewer-password-123")
	resp = env.do("POST", "/api/v1/tokens", viewerTok, map[string]any{"name": "esc", "scopes": []string{"admin"}})
	decodeBody(t, resp)
	if resp.StatusCode != 400 {
		t.Fatalf("viewer token escalation should fail: %d", resp.StatusCode)
	}
	// List tokens must not return raw token values.
	resp = env.do("GET", "/api/v1/tokens", env.token, nil)
	list := decodeBody(t, resp)
	for _, it := range list["items"].([]any) {
		m := it.(map[string]any)
		if _, hasRaw := m["token"]; hasRaw {
			t.Fatal("raw token returned in list")
		}
	}
	tokenID := created["token_id"].(string)
	resp = env.do("DELETE", "/api/v1/tokens/"+tokenID, env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("revoke token: %d", resp.StatusCode)
	}
	if resp := env.do("GET", "/api/v1/engagements", raw, nil); resp.StatusCode != 401 {
		t.Fatalf("revoked token accepted: %d", resp.StatusCode)
	}
}

func TestRunsCreateControlAndResume(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	body := map[string]any{
		"roe":          map[string]any{"engagement_id": "eng_lab", "status": "APPROVED", "revision": 1},
		"source_asset": "repo:local/vulnlab", "source_root": "/tmp/vulnlab", "fail_on": "high",
		"encrypt_evidence": true,
	}
	resp := env.do("POST", "/api/v1/runs", env.token, body)
	created := decodeBody(t, resp)
	if resp.StatusCode != 202 {
		t.Fatalf("create run: %d %v", resp.StatusCode, created)
	}
	runID, _ := created["run_id"].(string)
	if !strings.HasPrefix(runID, "run_") {
		t.Fatalf("bad run id: %v", created)
	}
	jobs := env.st.Jobs()
	if len(jobs) != 1 || jobs[0].Kind != "run" || jobs[0].EngagementID != "eng_lab" {
		t.Fatalf("unexpected jobs: %+v", jobs)
	}
	if jobs[0].Payload["run_id"] != runID || jobs[0].Payload["encrypt_evidence"] != true {
		t.Fatalf("unexpected payload: %v", jobs[0].Payload)
	}
	// Validation errors.
	for _, bad := range []map[string]any{
		{"roe": map[string]any{}},
		{"roe": map[string]any{"engagement_id": "eng_lab"}, "fail_on": "bogus"},
		{"roe": map[string]any{"engagement_id": "eng_lab"}, "source_asset": "repo:x"},
		{"roe": map[string]any{"engagement_id": "eng_lab"}, "target_url": "ftp://x"},
	} {
		r := env.do("POST", "/api/v1/runs", env.token, bad)
		decodeBody(t, r)
		if r.StatusCode != 400 {
			t.Fatalf("expected 400 for %v, got %d", bad, r.StatusCode)
		}
	}
	// Seed the run doc as the worker would.
	env.st.PutDoc("runs", runID, "default", "eng_lab", map[string]any{
		"run_id": runID, "engagement_id": "eng_lab", "status": "RUNNING", "exit_code": 0,
	})
	resp = env.do("GET", "/api/v1/runs/"+runID, env.token, nil)
	got := decodeBody(t, resp)
	if resp.StatusCode != 200 || got["run"].(map[string]any)["status"] != "RUNNING" {
		t.Fatalf("get run: %d %v", resp.StatusCode, got)
	}
	// Pause writes the control file.
	resp = env.do("POST", "/api/v1/runs/"+runID+"/pause", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 202 {
		t.Fatalf("pause: %d", resp.StatusCode)
	}
	ctlPath := filepath.Join(env.srv.cfg.RunsDir, runID, ".control.json")
	raw, err := os.ReadFile(ctlPath)
	if err != nil {
		t.Fatalf("control file missing: %v", err)
	}
	var ctl map[string]any
	if err := json.Unmarshal(raw, &ctl); err != nil || ctl["state"] != "pause" || ctl["requested_by"] != "user:admin" {
		t.Fatalf("unexpected control file: %s", raw)
	}
	if st, _ := os.Stat(ctlPath); st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("control file too open: %v", st.Mode().Perm())
	}
	// Resume without stored payload -> 409.
	resp = env.do("POST", "/api/v1/runs/"+runID+"/resume", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 409 {
		t.Fatalf("resume without payload: %d", resp.StatusCode)
	}
	env.st.PutDoc("runs", "payload:"+runID, "default", "eng_lab", map[string]any{
		"roe": map[string]any{"engagement_id": "eng_lab"}, "run_id": runID, "fail_on": "high",
	})
	resp = env.do("POST", "/api/v1/runs/"+runID+"/resume", env.token, nil)
	resumed := decodeBody(t, resp)
	if resp.StatusCode != 202 || resumed["control"] != "run" {
		t.Fatalf("resume: %d %v", resp.StatusCode, resumed)
	}
	jobs = env.st.Jobs()
	if len(jobs) != 2 || jobs[1].Kind != "resume" || jobs[1].Payload["resume"] != true {
		t.Fatalf("resume job missing: %+v", jobs)
	}
	// Cancel on a finished run -> 409.
	env.st.PutDoc("runs", runID, "default", "eng_lab", map[string]any{
		"run_id": runID, "engagement_id": "eng_lab", "status": "COMPLETED",
	})
	resp = env.do("POST", "/api/v1/runs/"+runID+"/cancel", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 409 {
		t.Fatalf("cancel finished run: %d", resp.StatusCode)
	}
	if resp := env.do("POST", "/api/v1/runs/run_missing/control", env.token, nil); resp.StatusCode != 404 {
		t.Fatalf("unknown action: %d", resp.StatusCode)
	}
}

func TestFindingsTransitionsAndRemediation(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.st.PutDoc("findings", "fnd_1", "default", "eng_lab", map[string]any{
		"finding_id": "fnd_1", "engagement_id": "eng_lab", "tenant_id": "default",
		"title": "Reflected XSS", "severity": "medium", "status": "DRAFT",
		"vulnerability_class": "xss", "asset": "repo:local/vulnlab",
		"discovered_run_id": "run_a", "created_at": "2026-12-29T00:00:01.000Z",
	})
	env.st.PutDoc("findings", "fnd_2", "default", "eng_lab", map[string]any{
		"finding_id": "fnd_2", "engagement_id": "eng_lab", "tenant_id": "default",
		"title": "Missing CSP", "severity": "high", "status": "VALIDATED",
		"vulnerability_class": "headers", "asset": "http://127.0.0.1:8080/",
		"discovered_run_id": "run_b", "validated_run_id": "run_b", "created_at": "2026-12-29T00:00:02.000Z",
	})
	// List filtering and pagination.
	resp := env.do("GET", "/api/v1/findings?engagement_id=eng_lab&status=VALIDATED", env.token, nil)
	page := decodeBody(t, resp)
	if resp.StatusCode != 200 || page["total"].(float64) != 1 {
		t.Fatalf("filtered findings: %d %v", resp.StatusCode, page)
	}
	resp = env.do("GET", "/api/v1/findings?engagement_id=eng_lab&run_id=run_a", env.token, nil)
	page = decodeBody(t, resp)
	if page["total"].(float64) != 1 {
		t.Fatalf("run filter: %v", page)
	}
	resp = env.do("GET", "/api/v1/findings?engagement_id=eng_lab&limit=1&offset=1", env.token, nil)
	page = decodeBody(t, resp)
	if len(page["items"].([]any)) != 1 || page["total"].(float64) != 2 {
		t.Fatalf("pagination: %v", page)
	}
	// Legal transition enqueues a job with the authenticated actor.
	resp = env.do("POST", "/api/v1/findings/fnd_1/transition", env.token, map[string]any{"to_status": "TRIAGE", "reason": "triage"})
	tr := decodeBody(t, resp)
	if resp.StatusCode != 202 {
		t.Fatalf("transition: %d %v", resp.StatusCode, tr)
	}
	jobs := env.st.Jobs()
	if len(jobs) != 1 || jobs[0].Kind != "finding_transition" || jobs[0].Payload["actor"] != "user:admin" || jobs[0].Payload["run_id"] != "run_a" {
		t.Fatalf("unexpected transition job: %+v", jobs)
	}
	// Illegal transition.
	resp = env.do("POST", "/api/v1/findings/fnd_1/transition", env.token, map[string]any{"to_status": "FIXED"})
	body := decodeBody(t, resp)
	if resp.StatusCode != 409 || body["error"].(map[string]any)["code"] != "ILLEGAL_TRANSITION" {
		t.Fatalf("illegal transition: %d %v", resp.StatusCode, body)
	}
	if resp := env.do("POST", "/api/v1/findings/fnd_missing/transition", env.token, map[string]any{"to_status": "TRIAGE"}); resp.StatusCode != 404 {
		t.Fatalf("missing finding: %d", resp.StatusCode)
	}
	// Remediate and retest.
	resp = env.do("POST", "/api/v1/findings/fnd_2/remediate", env.token, map[string]any{"source_root": "/tmp/x"})
	decodeBody(t, resp)
	if resp.StatusCode != 400 {
		t.Fatalf("remediate missing asset: %d", resp.StatusCode)
	}
	resp = env.do("POST", "/api/v1/findings/fnd_2/remediate", env.token, map[string]any{
		"source_asset": "repo:local/vulnlab", "source_root": "/tmp/vulnlab", "publish": true,
		"provider": "github", "repo": "owner/name", "base_branch": "main",
	})
	decodeBody(t, resp)
	if resp.StatusCode != 202 {
		t.Fatalf("remediate: %d", resp.StatusCode)
	}
	resp = env.do("POST", "/api/v1/findings/fnd_2/retest", env.token, map[string]any{
		"source_asset": "repo:local/vulnlab", "source_root": "/tmp/vulnlab-clean",
	})
	decodeBody(t, resp)
	if resp.StatusCode != 202 {
		t.Fatalf("retest: %d", resp.StatusCode)
	}
	jobs = env.st.Jobs()
	if len(jobs) != 3 || jobs[1].Kind != "remediate" || jobs[2].Kind != "retest" {
		t.Fatalf("remediation jobs: %+v", jobs)
	}
	// Remediation records.
	env.st.PutDoc("remediations", "rem_1", "default", "eng_lab", map[string]any{
		"remediation_id": "rem_1", "finding_id": "fnd_2", "status": "VERIFIED",
	})
	resp = env.do("GET", "/api/v1/remediations?finding_id=fnd_2", env.token, nil)
	rems := decodeBody(t, resp)
	if rems["total"].(float64) != 1 {
		t.Fatalf("remediations list: %v", rems)
	}
	resp = env.do("GET", "/api/v1/remediations/rem_1", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("get remediation: %d", resp.StatusCode)
	}
}

func TestActionsApprovalsAndEvents(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.st.PutDoc("actions", "act_1", "default", "eng_lab", map[string]any{
		"id": "act_1", "engagement_id": "eng_lab", "tenant_id": "default", "tool": "proof.lab_demo",
		"parameters": map[string]any{"asset": "repo:local/vulnlab"}, "actor": "agent:prover",
		"outcome": "pending_approval", "created_at": "2026-12-29T00:00:00.000Z",
	})
	resp := env.do("POST", "/api/v1/actions/act_1/approve", env.token, map[string]any{"strength": "strong", "ttl_seconds": 600})
	ap := decodeBody(t, resp)
	if resp.StatusCode != 202 {
		t.Fatalf("approve: %d %v", resp.StatusCode, ap)
	}
	jobs := env.st.Jobs()
	if len(jobs) != 1 || jobs[0].Kind != "approve_action" || jobs[0].Payload["approved_by"] != "user:admin" || jobs[0].Payload["strength"] != "strong" || jobs[0].Payload["ttl_seconds"].(float64) != 600 {
		t.Fatalf("approve job: %+v", jobs)
	}
	for _, bad := range []map[string]any{{"strength": "weak"}, {"ttl_seconds": 9999}, {"ttl_seconds": 0}} {
		r := env.do("POST", "/api/v1/actions/act_1/approve", env.token, bad)
		decodeBody(t, r)
		if r.StatusCode != 400 {
			t.Fatalf("expected 400 for %v, got %d", bad, r.StatusCode)
		}
	}
	if resp := env.do("POST", "/api/v1/actions/act_missing/approve", env.token, map[string]any{}); resp.StatusCode != 404 {
		t.Fatalf("missing action: %d", resp.StatusCode)
	}
	resp = env.do("GET", "/api/v1/actions?engagement_id=eng_lab&status=pending_approval", env.token, nil)
	acts := decodeBody(t, resp)
	if acts["total"].(float64) != 1 {
		t.Fatalf("actions list: %v", acts)
	}
	env.st.PutDoc("approvals", "apr_1", "default", "eng_lab", map[string]any{"approval_id": "apr_1", "engagement_id": "eng_lab"})
	resp = env.do("GET", "/api/v1/approvals?engagement_id=eng_lab", env.token, nil)
	approvals := decodeBody(t, resp)
	if approvals["total"].(float64) != 1 {
		t.Fatalf("approvals list: %v", approvals)
	}
	// Events REST.
	ev := env.st.AppendEvent(store.Event{TenantID: "default", EngagementID: "eng_lab", Type: "run.created", JSON: map[string]any{"event_id": "evt_1", "type": "run.created", "payload": map[string]any{"run_id": "run_a"}}})
	env.st.AppendEvent(store.Event{TenantID: "default", EngagementID: "eng_lab", Type: "finding.created", JSON: map[string]any{"event_id": "evt_2", "type": "finding.created"}})
	resp = env.do("GET", fmt.Sprintf("/api/v1/events?engagement_id=eng_lab&after_seq=%d", ev.Seq), env.token, nil)
	evs := decodeBody(t, resp)
	items := evs["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["seq"].(float64) != float64(ev.Seq+1) {
		t.Fatalf("events after_seq: %v", evs)
	}
	resp = env.do("GET", "/api/v1/events?engagement_id=eng_lab&type=finding.created", env.token, nil)
	evs = decodeBody(t, resp)
	if len(evs["items"].([]any)) != 1 {
		t.Fatalf("events type filter: %v", evs)
	}
}

func TestSSEReplayAndLiveEvents(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	first := env.st.AppendEvent(store.Event{TenantID: "default", EngagementID: "eng_lab", Type: "run.created", JSON: map[string]any{"event_id": "evt_1", "type": "run.created", "hello": "world"}})

	ticketResp := env.do("POST", "/api/v1/events/ticket", env.token, map[string]any{"engagement_id": "eng_lab"})
	ticketBody := decodeBody(t, ticketResp)
	if ticketResp.StatusCode != 201 {
		t.Fatalf("ticket mint: %d %v", ticketResp.StatusCode, ticketBody)
	}
	ticket := ticketBody["ticket"].(string)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", env.http.URL+"/api/v1/events/stream?engagement_id=eng_lab&ticket="+ticket, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := env.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("sse response: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	reader := bufio.NewReader(resp.Body)
	readEvent := func() (id, event, data string) {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("sse read: %v", err)
			}
			line = strings.TrimRight(line, "\r\n")
			switch {
			case strings.HasPrefix(line, "id: "):
				id = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				data = strings.TrimPrefix(line, "data: ")
			case line == "" && data != "":
				return id, event, data
			}
		}
	}
	id, evType, data := readEvent()
	if id != fmt.Sprint(first.Seq) || evType != "run.created" || !strings.Contains(data, "hello") {
		t.Fatalf("replay event mismatch: id=%q type=%q data=%q", id, evType, data)
	}
	// Live event after connection.
	go func() {
		time.Sleep(30 * time.Millisecond)
		env.st.AppendEvent(store.Event{TenantID: "default", EngagementID: "eng_lab", Type: "finding.created", JSON: map[string]any{"event_id": "evt_2", "type": "finding.created", "live": true}})
	}()
	id2, evType2, data2 := readEvent()
	if id2 == id || evType2 != "finding.created" || !strings.Contains(data2, "live") {
		t.Fatalf("live event mismatch: id=%q type=%q data=%q", id2, evType2, data2)
	}
	// Unauthenticated SSE -> 401 JSON.
	r2 := env.do("GET", "/api/v1/events/stream?engagement_id=eng_lab", "", nil)
	decodeBody(t, r2)
	if r2.StatusCode != 401 {
		t.Fatalf("sse without ticket: %d", r2.StatusCode)
	}
	// Tokens in URLs are rejected; the same ticket cannot be reused.
	r3 := env.do("GET", "/api/v1/events/stream?engagement_id=eng_lab&token="+env.token, "", nil)
	r3Body := decodeBody(t, r3)
	if r3.StatusCode != 401 || r3Body["error"].(map[string]any)["code"] != "TOKEN_IN_QUERY_FORBIDDEN" {
		t.Fatalf("token query must be rejected: %d %v", r3.StatusCode, r3Body)
	}
	r4 := env.do("GET", "/api/v1/events/stream?engagement_id=eng_lab&ticket="+ticket, "", nil)
	decodeBody(t, r4)
	if r4.StatusCode != 401 {
		t.Fatalf("reused ticket: %d", r4.StatusCode)
	}
}

func TestGraphQL(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.st.PutDoc("findings", "fnd_1", "default", "eng_lab", map[string]any{
		"finding_id": "fnd_1", "status": "VALIDATED", "severity": "medium",
	})
	env.st.PutDoc("runs", "run_1", "default", "eng_lab", map[string]any{"run_id": "run_1", "status": "COMPLETED"})
	q := `{ engagement(id: "eng_lab") summary(engagementId: "eng_lab") findings(engagementId: "eng_lab", status: "VALIDATED") graph(engagementId: "eng_lab") }`
	resp := env.do("POST", "/api/v1/graphql", env.token, map[string]any{"query": q})
	body := decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("graphql: %d %v", resp.StatusCode, body)
	}
	if _, hasErrors := body["errors"]; hasErrors {
		t.Fatalf("graphql errors: %v", body["errors"])
	}
	data := body["data"].(map[string]any)
	summary := data["summary"].(map[string]any)
	if summary["findings_total"].(float64) != 1 || summary["runs"].(float64) != 1 {
		t.Fatalf("summary: %v", summary)
	}
	if data["engagement"].(map[string]any)["name"] != "Lab Engagement" {
		t.Fatalf("engagement: %v", data["engagement"])
	}
	// Mutations are rejected.
	resp = env.do("POST", "/api/v1/graphql", env.token, map[string]any{"query": `mutation { nope }`})
	body = decodeBody(t, resp)
	if resp.StatusCode != 400 || body["error"].(map[string]any)["code"] != "MUTATIONS_NOT_ALLOWED" {
		t.Fatalf("mutation: %d %v", resp.StatusCode, body)
	}
	// Depth limit.
	deep := strings.Repeat("{", 12) + "x" + strings.Repeat("}", 12)
	resp = env.do("POST", "/api/v1/graphql", env.token, map[string]any{"query": deep})
	body = decodeBody(t, resp)
	if resp.StatusCode != 400 || body["error"].(map[string]any)["code"] != "QUERY_TOO_DEEP" {
		t.Fatalf("deep query: %d %v", resp.StatusCode, body)
	}
	// Auth required.
	if resp := env.do("POST", "/api/v1/graphql", "", map[string]any{"query": "{ summary(engagementId: \"eng_lab\") }"}); resp.StatusCode != 401 {
		t.Fatalf("graphql without token: %d", resp.StatusCode)
	}
}

func TestConsoleSecurityHeadersAndLimits(t *testing.T) {
	env := newTestEnv(t)
	// Console not built yet -> 503 JSON.
	resp := env.do("GET", "/", "", nil)
	body := decodeBody(t, resp)
	if resp.StatusCode != 503 || body["error"].(map[string]any)["code"] != "CONSOLE_NOT_BUILT" {
		t.Fatalf("missing console: %d %v", resp.StatusCode, body)
	}
	// Build a tiny console.
	os.MkdirAll(env.srv.cfg.ConsoleDir, 0o755)
	os.WriteFile(filepath.Join(env.srv.cfg.ConsoleDir, "index.html"), []byte("<html><body>console</body></html>"), 0o644)
	os.WriteFile(filepath.Join(env.srv.cfg.ConsoleDir, "app.js"), []byte("console.log('aegis')"), 0o644)
	resp = env.do("GET", "/", "", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("console index: %d headers=%v", resp.StatusCode, resp.Header)
	}
	decodeHTML(t, resp)
	resp = env.do("GET", "/findings/abc", "", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("spa fallback: %d", resp.StatusCode)
	}
	decodeHTML(t, resp)
	resp = env.do("GET", "/app.js", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "javascript") {
		t.Fatalf("static js: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	decodeHTML(t, resp)
	resp = env.do("GET", "/api/v1/does-not-exist", env.token, nil)
	body = decodeBody(t, resp)
	if resp.StatusCode != 404 || body["error"].(map[string]any)["code"] != "NOT_FOUND" {
		t.Fatalf("unknown api: %d %v", resp.StatusCode, body)
	}
	// Request ID echo and body limit.
	req, _ := http.NewRequest("GET", env.http.URL+"/healthz", nil)
	req.Header.Set("X-Request-ID", "req_test_1234")
	resp, err := env.http.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("X-Request-ID") != "req_test_1234" {
		t.Fatalf("request id not echoed: %q", resp.Header.Get("X-Request-ID"))
	}
	decodeHTML(t, resp)
	big := `{"query":"` + strings.Repeat("a", maxBodyBytes+100) + `"}`
	resp = env.do("POST", "/api/v1/graphql", env.token, big)
	body = decodeBody(t, resp)
	if resp.StatusCode != 413 {
		t.Fatalf("oversized body: %d %v", resp.StatusCode, body)
	}
	// Invalid JSON -> 400.
	resp = env.do("POST", "/api/v1/runs", env.token, "{not json")
	body = decodeBody(t, resp)
	if resp.StatusCode != 400 || body["error"].(map[string]any)["code"] != "INVALID_JSON" {
		t.Fatalf("invalid json: %d %v", resp.StatusCode, body)
	}
}

func decodeHTML(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return string(raw)
}

func TestHealthReadyMetricsAndBootstrap(t *testing.T) {
	st := store.NewMemoryStore()
	cfg := DefaultConfig()
	cfg.RunsDir = filepath.Join(t.TempDir(), "runs")
	cfg.MetricsToken = "metrics-secret-token-123"
	srv := New(st, cfg)
	srv.SetLogger(log.New(io.Discard, "", 0))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	client := ts.Client()
	resp, _ := client.Get(ts.URL + "/readyz")
	if resp.StatusCode != 200 {
		t.Fatalf("readyz: %d", resp.StatusCode)
	}
	resp.Body.Close()
	st.FailPing = true
	resp, _ = client.Get(ts.URL + "/readyz")
	if resp.StatusCode != 503 {
		t.Fatalf("readyz down: %d", resp.StatusCode)
	}
	resp.Body.Close()
	st.FailPing = false
	st.PutDoc("runs", "run_1", "default", "eng", map[string]any{"run_id": "run_1"})
	// Metrics fail closed without the admin token or configured metrics token.
	resp, _ = client.Get(ts.URL + "/metrics")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("anonymous metrics: %d", resp.StatusCode)
	}
	metricReq, _ := http.NewRequest("GET", ts.URL+"/metrics", nil)
	metricReq.Header.Set("Authorization", "Bearer metrics-secret-token-123")
	resp, _ = client.Do(metricReq)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("metrics with token: %d", resp.StatusCode)
	}
	text := string(raw)
	for _, want := range []string{"aegis_runs_total 1", "aegis_queue_depth", "aegis_http_requests_total", "aegis_outbox_lag_seconds"} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
	// Bootstrap errors and success.
	srv.cfg.BootstrapAdminUser = "root"
	srv.cfg.BootstrapAdminPassword = ""
	if err := srv.Bootstrap(context.Background()); err == nil {
		t.Fatal("partial bootstrap should fail")
	}
	srv.cfg.BootstrapAdminUser = "root"
	srv.cfg.BootstrapAdminPassword = "short"
	if err := srv.Bootstrap(context.Background()); err == nil {
		t.Fatal("short bootstrap password should fail")
	}
	srv.cfg.BootstrapAdminPassword = "bootstrap-password-123"
	if err := srv.Bootstrap(context.Background()); err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	users, _ := st.ListUsers(context.Background())
	if len(users) != 1 || users[0].Username != "root" || users[0].Role != auth.RoleAdmin {
		t.Fatalf("bootstrap users: %+v", users)
	}
	// Second bootstrap is a no-op.
	srv.cfg.BootstrapAdminUser = "other"
	if err := srv.Bootstrap(context.Background()); err != nil {
		t.Fatalf("second bootstrap: %v", err)
	}
	if users, _ := st.ListUsers(context.Background()); len(users) != 1 {
		t.Fatalf("bootstrap should not create a second admin: %+v", users)
	}
}

func TestTenantIsolation(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.st.PutDoc("engagements", "eng_other", "tenant-b", "eng_other", map[string]any{
		"engagement_id": "eng_other", "name": "Other Tenant", "tenant_id": "tenant-b",
	})
	resp := env.do("GET", "/api/v1/engagements/eng_other", env.token, nil)
	body := decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("cross-tenant engagement visible: %d %v", resp.StatusCode, body)
	}
	resp = env.do("POST", "/api/v1/tokens", env.token, map[string]any{"name": "tenant-b-token", "scopes": []string{"tenant:tenant-b"}})
	created := decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("tenant token: %d %v", resp.StatusCode, created)
	}
	tbToken := created["token"].(string)
	resp = env.do("GET", "/api/v1/engagements/eng_other", tbToken, nil)
	body = decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("tenant-b token should read its engagement: %d %v", resp.StatusCode, body)
	}
	resp = env.do("GET", "/api/v1/engagements/eng_lab", tbToken, nil)
	body = decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("tenant-b token read default engagement: %d %v", resp.StatusCode, body)
	}
}

func TestNonAdminCannotMintTenantToken(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.st.PutDoc("findings", "fnd_tb", "tenant-b", "eng_other", map[string]any{
		"finding_id": "fnd_tb", "engagement_id": "eng_other", "status": "VALIDATED",
		"tenant_id": "tenant-b", "asset": "repo:local/vulnlab",
	})
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "viewer1", "password": "viewer-password-123", "role": "viewer",
	})
	if resp.StatusCode != 201 {
		body := decodeBody(t, resp)
		t.Fatalf("create viewer: %d %v", resp.StatusCode, body)
	}
	viewerToken := env.login("viewer1", "viewer-password-123")
	if resp := env.do("GET", "/api/v1/findings/fnd_tb", viewerToken, nil); resp.StatusCode != 404 {
		t.Fatalf("viewer session read tenant-b finding: %d", resp.StatusCode)
	}
	// A non-admin must not be able to mint a token that selects another tenant.
	resp = env.do("POST", "/api/v1/tokens", viewerToken, map[string]any{
		"name": "escape", "scopes": []string{"viewer", "tenant:tenant-b"},
	})
	body := decodeBody(t, resp)
	if resp.StatusCode != 403 || body["error"].(map[string]any)["code"] != "FORBIDDEN" {
		t.Fatalf("viewer tenant token was not rejected: %d %v", resp.StatusCode, body)
	}
	if resp := env.do("GET", "/api/v1/findings/fnd_tb", viewerToken, nil); resp.StatusCode != 404 {
		t.Fatalf("viewer session escaped tenant after rejected mint: %d", resp.StatusCode)
	}
	// An operator is also denied a tenant-selecting token.
	resp = env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "operator1", "password": "operator-password-123", "role": "operator",
	})
	if resp.StatusCode != 201 {
		decodeBody(t, resp)
		t.Fatalf("create operator: %d", resp.StatusCode)
	}
	opToken := env.login("operator1", "operator-password-123")
	resp = env.do("POST", "/api/v1/tokens", opToken, map[string]any{
		"name": "escape-op", "scopes": []string{"tenant:tenant-b"},
	})
	body = decodeBody(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("operator tenant token was not rejected: %d %v", resp.StatusCode, body)
	}
	// Role-reducing tokens for the caller's own tenant still work.
	resp = env.do("POST", "/api/v1/tokens", opToken, map[string]any{
		"name": "reader", "scopes": []string{"viewer"},
	})
	created := decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("non-admin own-tenant role-reducing token: %d %v", resp.StatusCode, created)
	}
	if resp := env.do("GET", "/api/v1/findings/fnd_tb", created["token"].(string), nil); resp.StatusCode != 404 {
		t.Fatalf("own-tenant token read tenant-b finding: %d", resp.StatusCode)
	}
}

func TestEmptyTenantDocumentsAreAdminOnly(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	// A legacy or malformed document without a tenant must not be world-readable.
	env.st.PutDoc("findings", "fnd_empty", "", "eng_lab", map[string]any{
		"finding_id": "fnd_empty", "engagement_id": "eng_lab", "status": "VALIDATED",
		"tenant_id": "", "asset": "repo:local/vulnlab",
	})
	resp := env.do("GET", "/api/v1/findings/fnd_empty", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("admin should read an empty-tenant document: %d", resp.StatusCode)
	}
	// Admin creates a viewer user and a tenant-b scoped token for that viewer.
	resp = env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "viewerb", "password": "viewer-password-123", "role": "viewer",
	})
	user := decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("create viewer: %d %v", resp.StatusCode, user)
	}
	resp = env.do("POST", "/api/v1/tokens", env.token, map[string]any{
		"name": "tb-viewer", "user_id": user["user_id"], "scopes": []string{"viewer", "tenant:tenant-b"},
	})
	tok := decodeBody(t, resp)
	if resp.StatusCode != 201 {
		t.Fatalf("create tenant-b viewer token: %d %v", resp.StatusCode, tok)
	}
	tbViewer := tok["token"].(string)
	resp = env.do("GET", "/api/v1/findings/fnd_empty", tbViewer, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("non-admin read an empty-tenant document: %d", resp.StatusCode)
	}
	resp = env.do("GET", "/api/v1/findings?engagement_id=eng_lab", tbViewer, nil)
	page := decodeBody(t, resp)
	if resp.StatusCode != 200 || page["total"].(float64) != 0 {
		t.Fatalf("empty-tenant document leaked into a non-admin list: %d %v", resp.StatusCode, page)
	}
	// A tenant-b document is visible to the tenant-b viewer and not to the admin
	// session, which is bound to the default tenant.
	env.st.PutDoc("findings", "fnd_tb", "tenant-b", "eng_other", map[string]any{
		"finding_id": "fnd_tb", "engagement_id": "eng_other", "status": "VALIDATED",
		"tenant_id": "tenant-b", "asset": "repo:local/vulnlab",
	})
	resp = env.do("GET", "/api/v1/findings/fnd_tb", tbViewer, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("tenant-b viewer should read its document: %d", resp.StatusCode)
	}
	resp = env.do("GET", "/api/v1/findings/fnd_tb", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("default-tenant admin read a tenant-b document: %d", resp.StatusCode)
	}
}

func TestRunIDValidationBeforePathUse(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	for _, bad := range []string{"ab", "bad!id", "run.with.dots", "-"} {
		resp := env.do("GET", "/api/v1/runs/"+bad, env.token, nil)
		body := decodeBody(t, resp)
		if resp.StatusCode != 404 || body["error"].(map[string]any)["code"] != "RUN_NOT_FOUND" {
			t.Fatalf("GET run %q: %d %v", bad, resp.StatusCode, body)
		}
		resp = env.do("POST", "/api/v1/runs/"+bad+"/pause", env.token, nil)
		body = decodeBody(t, resp)
		if resp.StatusCode != 404 || body["error"].(map[string]any)["code"] != "RUN_NOT_FOUND" {
			t.Fatalf("pause run %q: %d %v", bad, resp.StatusCode, body)
		}
		if _, err := os.Stat(filepath.Join(env.srv.cfg.RunsDir, bad)); err == nil {
			t.Fatalf("invalid run id %q created a directory", bad)
		}
	}
	// A stored document with an invalid id is still not reachable through the path.
	env.st.PutDoc("runs", "bad!id", "default", "eng_lab", map[string]any{
		"run_id": "bad!id", "engagement_id": "eng_lab", "status": "RUNNING",
	})
	resp := env.do("GET", "/api/v1/runs/bad!id", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("invalid stored run id should be unreachable: %d", resp.StatusCode)
	}
}

func TestAutomationOnlyTransitionsRejected(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	env.st.PutDoc("findings", "fnd_triage", "default", "eng_lab", map[string]any{
		"finding_id": "fnd_triage", "engagement_id": "eng_lab", "status": "TRIAGE",
		"discovered_run_id": "run_a",
	})
	env.st.PutDoc("findings", "fnd_retest", "default", "eng_lab", map[string]any{
		"finding_id": "fnd_retest", "engagement_id": "eng_lab", "status": "RETEST_REQUIRED",
		"discovered_run_id": "run_a", "validated_run_id": "run_a",
	})
	cases := []struct{ id, to string }{
		{"fnd_triage", "VALIDATED"},
		{"fnd_retest", "FIXED"},
	}
	for _, tc := range cases {
		resp := env.do("POST", "/api/v1/findings/"+tc.id+"/transition", env.token, map[string]any{
			"to_status": tc.to, "reason": "operator request",
		})
		body := decodeBody(t, resp)
		if resp.StatusCode != 409 || body["error"].(map[string]any)["code"] != "TRANSITION_REQUIRES_AUTOMATION" {
			t.Fatalf("%s -> %s: %d %v", tc.id, tc.to, resp.StatusCode, body)
		}
	}
	if jobs := env.st.Jobs(); len(jobs) != 0 {
		t.Fatalf("automation-only transitions must not enqueue jobs: %+v", jobs)
	}
	// Other evidence-independent human edges still enqueue.
	resp := env.do("POST", "/api/v1/findings/fnd_triage/transition", env.token, map[string]any{
		"to_status": "ACCEPTED_RISK", "reason": "accepted by owner",
	})
	decodeBody(t, resp)
	if resp.StatusCode != 202 {
		t.Fatalf("TRIAGE -> ACCEPTED_RISK should still enqueue: %d", resp.StatusCode)
	}
	if jobs := env.st.Jobs(); len(jobs) != 1 || jobs[0].Kind != "finding_transition" {
		t.Fatalf("unexpected jobs: %+v", jobs)
	}
}

func TestJobsReadAndRetry(t *testing.T) {
	env := newTestEnv(t)
	env.seedEngagement("eng_lab")
	started := time.Now().UTC().Add(-time.Minute)
	finished := time.Now().UTC()
	failed := store.Job{
		JobID: "job_failed_1", Kind: "run", TenantID: "default", EngagementID: "eng_lab",
		Payload: map[string]any{"run_id": "run_1"}, Status: "FAILED", WorkerID: "worker-1",
		Attempts: 3, CreatedAt: started, StartedAt: &started, FinishedAt: &finished, Error: "TOOL_ERROR",
	}
	queued := store.Job{
		JobID: "job_queued_1", Kind: "run", TenantID: "default", EngagementID: "eng_lab",
		Payload: map[string]any{"run_id": "run_2"}, Status: "QUEUED", CreatedAt: finished,
	}
	otherTenant := store.Job{
		JobID: "job_other_1", Kind: "run", TenantID: "tenant-b", EngagementID: "eng_other",
		Payload: map[string]any{}, Status: "FAILED", CreatedAt: finished,
	}
	for _, j := range []store.Job{failed, queued, otherTenant} {
		if err := env.st.EnqueueJob(context.Background(), j); err != nil {
			t.Fatal(err)
		}
	}
	// Viewer can read job status; payload is not exposed.
	resp := env.do("POST", "/api/v1/users", env.token, map[string]string{
		"username": "viewerj", "password": "viewer-password-123", "role": "viewer",
	})
	decodeBody(t, resp)
	viewerTok := env.login("viewerj", "viewer-password-123")
	resp = env.do("GET", "/api/v1/jobs/job_failed_1", viewerTok, nil)
	jobBody := decodeBody(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("viewer get job: %d %v", resp.StatusCode, jobBody)
	}
	job := jobBody["job"].(map[string]any)
	if job["status"] != "FAILED" || job["attempts"].(float64) != 3 || job["worker_id"] != "worker-1" || job["error"] != "TOOL_ERROR" {
		t.Fatalf("unexpected job: %v", job)
	}
	if _, hasPayload := job["payload"]; hasPayload {
		t.Fatal("job payload should not be exposed")
	}
	// Invalid id and cross-tenant job are hidden; empty tenant is admin-only.
	resp = env.do("GET", "/api/v1/jobs/not-a-job", viewerTok, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("invalid job id: %d", resp.StatusCode)
	}
	resp = env.do("GET", "/api/v1/jobs/job_other_1", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("admin default tenant read tenant-b job: %d", resp.StatusCode)
	}
	resp = env.do("GET", "/api/v1/jobs/job_missing_1", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("missing job: %d", resp.StatusCode)
	}
	// Viewer cannot retry.
	resp = env.do("POST", "/api/v1/jobs/job_failed_1/retry", viewerTok, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 403 {
		t.Fatalf("viewer retry: %d", resp.StatusCode)
	}
	// Operator/admin retries a FAILED job.
	resp = env.do("POST", "/api/v1/jobs/job_failed_1/retry", env.token, nil)
	retried := decodeBody(t, resp)
	if resp.StatusCode != 202 || retried["status"] != "QUEUED" {
		t.Fatalf("retry failed job: %d %v", resp.StatusCode, retried)
	}
	got, err := env.st.GetJob(context.Background(), "job_failed_1")
	if err != nil || got.Status != "QUEUED" || got.Attempts != 0 || got.WorkerID != "" || got.Error != "" || got.StartedAt != nil || got.FinishedAt != nil || got.LeaseExpiresAt != nil {
		t.Fatalf("retry did not reset job: %+v err=%v", got, err)
	}
	// Retrying a non-FAILED job is a conflict.
	resp = env.do("POST", "/api/v1/jobs/job_queued_1/retry", env.token, nil)
	body := decodeBody(t, resp)
	if resp.StatusCode != 409 || body["error"].(map[string]any)["code"] != "JOB_NOT_FAILED" {
		t.Fatalf("retry queued job: %d %v", resp.StatusCode, body)
	}
	resp = env.do("POST", "/api/v1/jobs/job_missing_1/retry", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("retry missing job: %d", resp.StatusCode)
	}
	resp = env.do("POST", "/api/v1/jobs/not-a-job/retry", env.token, nil)
	decodeBody(t, resp)
	if resp.StatusCode != 404 {
		t.Fatalf("retry invalid job id: %d", resp.StatusCode)
	}
}

func TestWriteFileAtomicIsUniqueAndClean(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out", ".control.json")
	const writers = 24
	want := make(map[string]bool, writers)
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		content := []byte(fmt.Sprintf("{\"writer\": %d, \"pad\": \"%s\"}", i, strings.Repeat("x", 256)))
		want[string(content)] = true
		wg.Add(1)
		go func(data []byte) {
			defer wg.Done()
			if err := writeFileAtomic(path, data, 0o600); err != nil {
				errs <- err
			}
		}(content)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write failed: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !want[string(got)] {
		t.Fatalf("final file is not one complete write: %q", got)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("file too open: %v", st.Mode().Perm())
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != filepath.Base(path) {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
}
