package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"aegis-controlplane/internal/auth"
	"aegis-controlplane/internal/store"
)

var (
	runIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{4,80}$`)
	jobIDRe   = regexp.MustCompile(`^job_[A-Za-z0-9_-]{4,80}$`)
	repoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	failOnSet = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
)

// findingTransitions mirrors aegis.findings.ALLOWED_TRANSITIONS.
var findingTransitions = map[string]map[string]bool{
	"DRAFT":           {"TRIAGE": true, "FALSE_POSITIVE": true},
	"TRIAGE":          {"VALIDATED": true, "FALSE_POSITIVE": true, "ACCEPTED_RISK": true, "CANNOT_CONFIRM": true},
	"VALIDATED":       {"FIX_READY": true, "RETEST_REQUIRED": true, "FALSE_POSITIVE": true, "ACCEPTED_RISK": true, "CANNOT_CONFIRM": true},
	"FIX_READY":       {"RETEST_REQUIRED": true},
	"RETEST_REQUIRED": {"FIXED": true, "VALIDATED": true, "CANNOT_CONFIRM": true},
	"CANNOT_CONFIRM":  {"TRIAGE": true},
	"FIXED":           {},
	"FALSE_POSITIVE":  {},
	"ACCEPTED_RISK":   {},
}

// randomID returns a cryptographically random identifier. It fails closed on
// RNG failure instead of falling back to predictable time-based values.
func randomID(prefix string, n int) (string, error) {
	buf := make([]byte, n)
	if _, err := randRead(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

// canSeeTenant enforces exact tenant matching. Documents without a tenant are
// fail-closed: only a session/API principal with the admin role may read them.
func canSeeTenant(p auth.Principal, docTenant string) bool {
	if docTenant == "" {
		return p.Role == auth.RoleAdmin
	}
	return p.TenantID != "" && docTenant == p.TenantID
}

// listDocs returns tenant-visible documents of one collection for an engagement.
func (s *Server) listDocs(ctx context.Context, p auth.Principal, collection, engagementID string) ([]store.Document, error) {
	docs, err := s.store.ListDocs(ctx, collection, "", engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]store.Document, 0, len(docs))
	for _, d := range docs {
		if !canSeeTenant(p, d.TenantID) {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

func (s *Server) loadDoc(ctx context.Context, p auth.Principal, collection, id string) (store.Document, bool) {
	doc, err := s.store.GetDoc(ctx, collection, id)
	if err != nil {
		return store.Document{}, false
	}
	if !canSeeTenant(p, doc.TenantID) {
		return store.Document{}, false
	}
	return doc, true
}

// ---- health, readiness, metrics -----------------------------------------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "service": serviceName, "version": serviceVersion,
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unavailable", "database": "down"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready", "database": "ok"})
}

func promEscape(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return v
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeMetrics(r) {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "metrics require an admin token or configured metrics token")
		return
	}
	stats, err := s.store.Stats(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not read metrics")
		return
	}
	var b strings.Builder
	b.WriteString("# HELP aegis_runs_total Number of runs stored.\n# TYPE aegis_runs_total gauge\n")
	fmt.Fprintf(&b, "aegis_runs_total %d\n", stats.RunsTotal)
	b.WriteString("# HELP aegis_findings_by_status Number of findings by status.\n# TYPE aegis_findings_by_status gauge\n")
	statuses := make([]string, 0, len(stats.FindingsByStatus))
	for st := range stats.FindingsByStatus {
		statuses = append(statuses, st)
	}
	sort.Strings(statuses)
	for _, st := range statuses {
		fmt.Fprintf(&b, "aegis_findings_by_status{status=\"%s\"} %d\n", promEscape(st), stats.FindingsByStatus[st])
	}
	b.WriteString("# HELP aegis_actions_total Number of stored actions.\n# TYPE aegis_actions_total gauge\n")
	fmt.Fprintf(&b, "aegis_actions_total %d\n", stats.ActionsTotal)
	b.WriteString("# HELP aegis_denials_total Number of denied policy decisions.\n# TYPE aegis_denials_total gauge\n")
	fmt.Fprintf(&b, "aegis_denials_total %d\n", stats.DenialsTotal)
	b.WriteString("# HELP aegis_queue_depth Number of queued jobs.\n# TYPE aegis_queue_depth gauge\n")
	fmt.Fprintf(&b, "aegis_queue_depth %d\n", stats.QueueDepth)
	b.WriteString("# HELP aegis_outbox_lag_seconds Age in seconds of the oldest unpublished outbox row.\n# TYPE aegis_outbox_lag_seconds gauge\n")
	fmt.Fprintf(&b, "aegis_outbox_lag_seconds %.3f\n", stats.OutboxLagSeconds)
	b.WriteString("# HELP aegis_http_requests_total HTTP requests handled by method and status.\n# TYPE aegis_http_requests_total counter\n")
	s.metrics.mu.Lock()
	keys := make([]string, 0, len(s.metrics.requests))
	for k := range s.metrics.requests {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 2)
		fmt.Fprintf(&b, "aegis_http_requests_total{method=\"%s\",code=\"%s\"} %d\n",
			promEscape(parts[0]), promEscape(parts[1]), s.metrics.requests[k])
	}
	s.metrics.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

// ---- engagements ---------------------------------------------------------

func (s *Server) handleListEngagements(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	docs, err := s.listDocs(r.Context(), p, "engagements", r.URL.Query().Get("engagement_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list engagements")
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		items = append(items, d.JSON)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["created_at"]) < fmt.Sprint(items[j]["created_at"])
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func isRunDoc(d store.Document) bool {
	if !strings.HasPrefix(d.ID, "run_") {
		return false
	}
	_, ok := d.JSON["run_id"]
	return ok
}

func isRemediationDoc(d store.Document) bool {
	return strings.HasPrefix(d.ID, "rem_")
}

func (s *Server) handleGetEngagement(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	eng, ok := s.loadDoc(r.Context(), p, "engagements", id)
	if !ok {
		writeError(w, http.StatusNotFound, "ENGAGEMENT_NOT_FOUND", "engagement not found")
		return
	}
	runs, _ := s.listDocs(r.Context(), p, "runs", id)
	runItems := make([]map[string]any, 0)
	for _, d := range runs {
		if isRunDoc(d) {
			runItems = append(runItems, d.JSON)
		}
	}
	findings, _ := s.listDocs(r.Context(), p, "findings", id)
	counts := map[string]int{}
	for _, f := range findings {
		status := fmt.Sprint(f.JSON["status"])
		if status == "" {
			status = "UNKNOWN"
		}
		counts[status]++
	}
	rems, _ := s.listDocs(r.Context(), p, "remediations", id)
	remItems := make([]map[string]any, 0)
	for _, d := range rems {
		if isRemediationDoc(d) {
			remItems = append(remItems, d.JSON)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement":   eng.JSON,
		"runs":         runItems,
		"findings":     map[string]any{"total": len(findings), "by_status": counts},
		"remediations": remItems,
	})
}

func (s *Server) handleEngagementCoverage(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if _, ok := s.loadDoc(r.Context(), p, "engagements", id); !ok {
		writeError(w, http.StatusNotFound, "ENGAGEMENT_NOT_FOUND", "engagement not found")
		return
	}
	docs, err := s.listDocs(r.Context(), p, "coverage", id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list coverage")
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		items = append(items, d.JSON)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func node(id, typ, label string, data map[string]any) map[string]any {
	if data == nil {
		data = map[string]any{}
	}
	return map[string]any{"id": id, "type": typ, "label": label, "data": data}
}

func edge(source, target, typ string) map[string]any {
	return map[string]any{"id": source + "->" + target + ":" + typ, "source": source, "target": target, "type": typ}
}

// buildGraph constructs the deterministic asset + exploration graph used by REST
// and GraphQL. Its node/edge names match aegis/graph.py.
func (s *Server) buildGraph(ctx context.Context, p auth.Principal, engagementID string) (map[string]any, error) {
	nodes := map[string]map[string]any{}
	edges := map[string]map[string]any{}
	eng, ok := s.loadDoc(ctx, p, "engagements", engagementID)
	if !ok {
		return nil, store.ErrNotFound
	}
	engNode := "engagement:" + engagementID
	name := fmt.Sprint(eng.JSON["name"])
	if name == "" || name == "<nil>" {
		name = engagementID
	}
	nodes[engNode] = node(engNode, "engagement", name, map[string]any{"status": eng.JSON["status"]})

	assets, _ := s.listDocs(ctx, p, "assets", engagementID)
	for _, d := range assets {
		ident := fmt.Sprint(d.JSON["identifier"])
		if ident == "" || ident == "<nil>" {
			continue
		}
		aid := "asset:" + ident
		nodes[aid] = node(aid, "asset", ident, map[string]any{"kind": d.JSON["kind"]})
		edges[engNode+"->"+aid+":HAS_ASSET"] = edge(engNode, aid, "HAS_ASSET")
	}

	runs, _ := s.listDocs(ctx, p, "runs", engagementID)
	runIDs := map[string]bool{}
	for _, d := range runs {
		if !isRunDoc(d) {
			continue
		}
		runID := fmt.Sprint(d.JSON["run_id"])
		runIDs[runID] = true
		rid := "run:" + runID
		nodes[rid] = node(rid, "run", runID, map[string]any{
			"status": d.JSON["status"], "exit_code": d.JSON["exit_code"],
		})
		edges[engNode+"->"+rid+":HAS_RUN"] = edge(engNode, rid, "HAS_RUN")
	}

	objectives, _ := s.listDocs(ctx, p, "objectives", engagementID)
	for _, d := range objectives {
		oid := fmt.Sprint(d.JSON["objective_id"])
		if oid == "" || oid == "<nil>" {
			continue
		}
		nid := "objective:" + oid
		nodes[nid] = node(nid, "objective", fmt.Sprint(d.JSON["title"]), map[string]any{
			"role": d.JSON["role"], "status": d.JSON["status"],
		})
		if runID := fmt.Sprint(d.JSON["run_id"]); runIDs[runID] {
			rid := "run:" + runID
			edges[rid+"->"+nid+":HAS_OBJECTIVE"] = edge(rid, nid, "HAS_OBJECTIVE")
		}
	}

	actions, _ := s.listDocs(ctx, p, "actions", engagementID)
	for _, d := range actions {
		aid := fmt.Sprint(d.JSON["id"])
		if aid == "" || aid == "<nil>" {
			aid = d.ID
		}
		nid := "action:" + aid
		nodes[nid] = node(nid, "action", fmt.Sprint(d.JSON["tool"]), map[string]any{
			"actor": d.JSON["actor"], "outcome": d.JSON["outcome"],
		})
		if oid := fmt.Sprint(d.JSON["objective_id"]); oid != "" && oid != "<nil>" {
			onode := "objective:" + oid
			if _, exists := nodes[onode]; exists {
				edges[onode+"->"+nid+":HAS_ACTION"] = edge(onode, nid, "HAS_ACTION")
			}
		}
	}

	findings, _ := s.listDocs(ctx, p, "findings", engagementID)
	for _, d := range findings {
		fid := fmt.Sprint(d.JSON["finding_id"])
		if fid == "" || fid == "<nil>" {
			fid = d.ID
		}
		nid := "finding:" + fid
		label := fmt.Sprint(d.JSON["title"])
		if label == "" || label == "<nil>" {
			label = fid
		}
		nodes[nid] = node(nid, "finding", label, map[string]any{
			"severity": d.JSON["severity"], "status": d.JSON["status"], "proof_level": d.JSON["proof_level"],
		})
		for _, pair := range []struct {
			field string
			edge  string
		}{
			{"discovered_run_id", "RUN_DISCOVERED"},
			{"validated_run_id", "VALIDATED_BY"},
			{"retest_run_id", "RETESTED_BY"},
		} {
			if runID := fmt.Sprint(d.JSON[pair.field]); runID != "" && runID != "<nil>" && runIDs[runID] {
				rid := "run:" + runID
				edges[rid+"->"+nid+":"+pair.edge] = edge(rid, nid, pair.edge)
			}
		}
		if asset := fmt.Sprint(d.JSON["asset"]); asset != "" && asset != "<nil>" {
			anode := "asset:" + asset
			if _, exists := nodes[anode]; exists {
				edges[nid+"->"+anode+":AFFECTS"] = edge(nid, anode, "AFFECTS")
			}
		}
	}

	rems, _ := s.listDocs(ctx, p, "remediations", engagementID)
	for _, d := range rems {
		if !isRemediationDoc(d) {
			continue
		}
		remID := fmt.Sprint(d.JSON["remediation_id"])
		if remID == "" || remID == "<nil>" {
			remID = d.ID
		}
		nid := "remediation:" + remID
		nodes[nid] = node(nid, "remediation", remID, map[string]any{
			"status": d.JSON["status"], "rule_id": d.JSON["rule_id"],
		})
		if fid := fmt.Sprint(d.JSON["finding_id"]); fid != "" && fid != "<nil>" {
			fnode := "finding:" + fid
			if _, exists := nodes[fnode]; exists {
				edges[fnode+"->"+nid+":REMEDIATED_BY"] = edge(fnode, nid, "REMEDIATED_BY")
			}
		}
	}

	nodeList := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		nodeList = append(nodeList, n)
	}
	sort.Slice(nodeList, func(i, j int) bool { return fmt.Sprint(nodeList[i]["id"]) < fmt.Sprint(nodeList[j]["id"]) })
	edgeList := make([]map[string]any, 0, len(edges))
	for _, e := range edges {
		edgeList = append(edgeList, e)
	}
	sort.Slice(edgeList, func(i, j int) bool { return fmt.Sprint(edgeList[i]["id"]) < fmt.Sprint(edgeList[j]["id"]) })
	return map[string]any{"engagement_id": engagementID, "nodes": nodeList, "edges": edgeList}, nil
}

func (s *Server) handleEngagementGraph(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	graph, err := s.buildGraph(r.Context(), p, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "ENGAGEMENT_NOT_FOUND", "engagement not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not build graph")
		return
	}
	writeJSON(w, http.StatusOK, graph)
}

// ---- runs ----------------------------------------------------------------

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	engagementID := r.URL.Query().Get("engagement_id")
	docs, err := s.listDocs(r.Context(), p, "runs", engagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list runs")
		return
	}
	items := make([]map[string]any, 0)
	for _, d := range docs {
		if isRunDoc(d) {
			items = append(items, d.JSON)
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["started_at"]) > fmt.Sprint(items[j]["started_at"])
	})
	total := len(items)
	limit, offset := queryLimit(r, 50, 200), queryOffset(r)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items[offset:end], "total": total, "limit": limit, "offset": offset})
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if !runIDRe.MatchString(id) {
		writeError(w, http.StatusNotFound, "RUN_NOT_FOUND", "run not found")
		return
	}
	doc, ok := s.loadDoc(r.Context(), p, "runs", id)
	if !ok || !isRunDoc(doc) {
		writeError(w, http.StatusNotFound, "RUN_NOT_FOUND", "run not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": doc.JSON})
}

type createRunRequest struct {
	Roe             map[string]any `json:"roe"`
	SourceAsset     *string        `json:"source_asset"`
	SourceRoot      *string        `json:"source_root"`
	TargetURL       *string        `json:"target_url"`
	FailOn          *string        `json:"fail_on"`
	EngagementName  *string        `json:"engagement_name"`
	TenantID        *string        `json:"tenant_id"`
	RunID           *string        `json:"run_id"`
	EncryptEvidence bool           `json:"encrypt_evidence"`
}

func strVal(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func (s *Server) handleCreateRun(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	var req createRunRequest
	if err := decodeJSON(w, r, &req, maxBodyBytes); err != nil {
		writeDecodeError(w, err)
		return
	}
	if req.Roe == nil {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "roe document is required")
		return
	}
	engID, _ := req.Roe["engagement_id"].(string)
	if engID == "" || len(engID) > 128 || strings.ContainsAny(engID, " \t\r\n/\\") {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "roe.engagement_id is required")
		return
	}
	failOn := strVal(req.FailOn)
	if failOn == "" {
		failOn = "high"
	}
	if !failOnSet[failOn] {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "fail_on must be critical, high, medium, low, or info")
		return
	}
	sourceAsset, sourceRoot := strVal(req.SourceAsset), strVal(req.SourceRoot)
	if (sourceAsset == "") != (sourceRoot == "") {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "source_asset and source_root must be provided together")
		return
	}
	if len(sourceAsset) > 256 || len(sourceRoot) > 2048 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "source path is too long")
		return
	}
	targetURL := strVal(req.TargetURL)
	if targetURL != "" {
		lower := strings.ToLower(targetURL)
		if (!strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://")) || len(targetURL) > 2048 {
			writeError(w, http.StatusBadRequest, "INVALID_INPUT", "target_url must be an http(s) URL")
			return
		}
	}
	tenant := strVal(req.TenantID)
	if tenant == "" {
		tenant = p.TenantID
	}
	if tenant == "" {
		tenant = "default"
	}
	if p.Role != auth.RoleAdmin && tenant != p.TenantID {
		writeError(w, http.StatusForbidden, "TENANT_MISMATCH", "cannot create a run for another tenant")
		return
	}
	runID := strVal(req.RunID)
	if runID == "" {
		generated, err := randomID("run_", 10)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not allocate run id")
			return
		}
		runID = generated
	} else if !runIDRe.MatchString(runID) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "run_id must be 4-80 letters, digits, dash, underscore")
		return
	}
	if _, err := s.store.GetDoc(r.Context(), "runs", runID); err == nil {
		writeError(w, http.StatusConflict, "RUN_ID_EXISTS", "run_id already exists")
		return
	}
	if err := s.ensureRunsDir(); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not prepare runs directory")
		return
	}
	outDir := s.runOutDir(runID)
	engagementName := strVal(req.EngagementName)
	if engagementName == "" {
		engagementName = "web-run"
	}
	if len(engagementName) > 128 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "engagement_name is too long")
		return
	}
	payload := map[string]any{
		"roe":              req.Roe,
		"run_id":           runID,
		"out_dir":          outDir,
		"source_asset":     sourceAsset,
		"source_root":      sourceRoot,
		"target_url":       targetURL,
		"fail_on":          failOn,
		"engagement_name":  engagementName,
		"tenant_id":        tenant,
		"encrypt_evidence": req.EncryptEvidence,
		"requested_by":     "user:" + p.Username,
	}
	jobID, err := randomID("job_", 12)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not allocate job id")
		return
	}
	job := store.Job{
		JobID:        jobID,
		Kind:         "run",
		TenantID:     tenant,
		EngagementID: engID,
		Payload:      payload,
		Status:       "QUEUED",
		CreatedAt:    s.now(),
	}
	if err := s.store.EnqueueJob(r.Context(), job); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not enqueue run job")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id": job.JobID, "run_id": runID, "status": "QUEUED",
	})
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// Unique temp file in the target directory: concurrent writers never share a name.
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Server) writeControl(runID, state, actor string) error {
	path := filepath.Join(s.runOutDir(runID), ".control.json")
	payload := map[string]any{
		"state": state, "run_id": runID, "requested_at": s.now().Format(time.RFC3339Nano),
		"requested_by": actor,
	}
	raw, err := marshalJSON(payload)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

func marshalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

func (s *Server) handleRunControl(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	action := r.PathValue("action")
	if action != "pause" && action != "resume" && action != "cancel" {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "unknown run control action")
		return
	}
	// Validate before the id can reach a filesystem path in runOutDir.
	if !runIDRe.MatchString(id) {
		writeError(w, http.StatusNotFound, "RUN_NOT_FOUND", "run not found")
		return
	}
	doc, ok := s.loadDoc(r.Context(), p, "runs", id)
	if !ok || !isRunDoc(doc) {
		writeError(w, http.StatusNotFound, "RUN_NOT_FOUND", "run not found")
		return
	}
	status := fmt.Sprint(doc.JSON["status"])
	switch status {
	case "COMPLETED", "CANCELLED", "FAILED", "DENIED":
		writeError(w, http.StatusConflict, "RUN_ALREADY_FINISHED", "run has already finished")
		return
	}
	actor := "user:" + p.Username
	if action == "resume" {
		payloadDoc, err := s.store.GetDoc(r.Context(), "runs", "payload:"+id)
		if err != nil {
			writeError(w, http.StatusConflict, "RUN_PAYLOAD_UNAVAILABLE", "original run payload is not available for resume")
			return
		}
		payload := payloadDoc.JSON
		payload["run_id"] = id
		payload["out_dir"] = s.runOutDir(id)
		payload["resume"] = true
		payload["requested_by"] = actor
		if err := s.writeControl(id, "run", actor); err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not write control file")
			return
		}
		jobID, err := randomID("job_", 12)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not allocate job id")
			return
		}
		job := store.Job{
			JobID: jobID, Kind: "resume", TenantID: doc.TenantID,
			EngagementID: doc.EngagementID, Payload: payload, Status: "QUEUED", CreatedAt: s.now(),
		}
		if err := s.store.EnqueueJob(r.Context(), job); err != nil {
			writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not enqueue resume job")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"run_id": id, "control": "run", "job_id": job.JobID, "status": "QUEUED"})
		return
	}
	// pause or cancel
	state := action
	if err := s.writeControl(id, state, actor); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not write control file")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"run_id": id, "control": state})
}

// ---- findings / remediations --------------------------------------------

func findingBelongsToRun(doc map[string]any, runID string) bool {
	for _, field := range []string{"discovered_run_id", "validated_run_id", "retest_run_id"} {
		if fmt.Sprint(doc[field]) == runID {
			return true
		}
	}
	if hist, ok := doc["history"].([]any); ok {
		for _, h := range hist {
			if m, ok := h.(map[string]any); ok && fmt.Sprint(m["run_id"]) == runID {
				return true
			}
		}
	}
	return false
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	q := r.URL.Query()
	docs, err := s.listDocs(r.Context(), p, "findings", q.Get("engagement_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list findings")
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		if st := q.Get("status"); st != "" && fmt.Sprint(d.JSON["status"]) != st {
			continue
		}
		if sev := q.Get("severity"); sev != "" && fmt.Sprint(d.JSON["severity"]) != sev {
			continue
		}
		if runID := q.Get("run_id"); runID != "" && !findingBelongsToRun(d.JSON, runID) {
			continue
		}
		items = append(items, d.JSON)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["created_at"]) > fmt.Sprint(items[j]["created_at"])
	})
	total := len(items)
	limit, offset := queryLimit(r, 50, 200), queryOffset(r)
	if offset > total {
		offset = total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items[offset:end], "total": total, "limit": limit, "offset": offset})
}

func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	doc, ok := s.loadDoc(r.Context(), p, "findings", r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "FINDING_NOT_FOUND", "finding not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": doc.JSON})
}

type transitionRequest struct {
	ToStatus string `json:"to_status"`
	Reason   string `json:"reason"`
}

func (s *Server) enqueue(w http.ResponseWriter, r *http.Request, kind, tenant, engagementID string, payload map[string]any) {
	jobID, err := randomID("job_", 12)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not allocate job id")
		return
	}
	job := store.Job{
		JobID: jobID, Kind: kind, TenantID: tenant,
		EngagementID: engagementID, Payload: payload, Status: "QUEUED", CreatedAt: s.now(),
	}
	if err := s.store.EnqueueJob(r.Context(), job); err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not enqueue job")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": job.JobID, "status": "QUEUED"})
}

func (s *Server) handleFindingTransition(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	var req transitionRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.ToStatus = strings.TrimSpace(req.ToStatus)
	if len(req.Reason) > 2000 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "reason is too long")
		return
	}
	doc, ok := s.loadDoc(r.Context(), p, "findings", id)
	if !ok {
		writeError(w, http.StatusNotFound, "FINDING_NOT_FOUND", "finding not found")
		return
	}
	from := fmt.Sprint(doc.JSON["status"])
	allowed, known := findingTransitions[from]
	if !known || !allowed[req.ToStatus] {
		writeError(w, http.StatusConflict, "ILLEGAL_TRANSITION", fmt.Sprintf("transition %s -> %s is not allowed", from, req.ToStatus))
		return
	}
	// These edges need independent evidence (verification refs or a clean retest)
	// that the human transition endpoint does not carry. The Verifier and the
	// RetestWorker own them; reject here instead of enqueuing a job that must fail.
	if (from == "TRIAGE" && req.ToStatus == "VALIDATED") || (from == "RETEST_REQUIRED" && req.ToStatus == "FIXED") {
		writeError(w, http.StatusConflict, "TRANSITION_REQUIRES_AUTOMATION",
			fmt.Sprintf("transition %s -> %s requires independent verification or retest evidence and is owned by the worker", from, req.ToStatus))
		return
	}
	runID := fmt.Sprint(doc.JSON["validated_run_id"])
	if runID == "" || runID == "<nil>" {
		runID = fmt.Sprint(doc.JSON["discovered_run_id"])
	}
	if runID == "<nil>" {
		runID = ""
	}
	actor := "user:" + p.Username
	s.enqueue(w, r, "finding_transition", doc.TenantID, doc.EngagementID, map[string]any{
		"finding_id": id, "from_status": from, "to_status": req.ToStatus, "reason": req.Reason,
		"actor": actor, "run_id": runID, "requested_by": actor,
	})
}

type remediateRequest struct {
	SourceAsset string `json:"source_asset"`
	SourceRoot  string `json:"source_root"`
	Publish     bool   `json:"publish"`
	Provider    string `json:"provider"`
	Repo        string `json:"repo"`
	BaseBranch  string `json:"base_branch"`
}

func (s *Server) handleFindingRemediate(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	var req remediateRequest
	if err := decodeJSON(w, r, &req, 32<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.SourceAsset, req.SourceRoot = strings.TrimSpace(req.SourceAsset), strings.TrimSpace(req.SourceRoot)
	if req.SourceAsset == "" || req.SourceRoot == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "source_asset and source_root are required")
		return
	}
	if len(req.SourceAsset) > 256 || len(req.SourceRoot) > 2048 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "source path is too long")
		return
	}
	if req.Provider == "" {
		req.Provider = "local"
	}
	if req.Provider != "local" && req.Provider != "github" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "provider must be local or github")
		return
	}
	if req.Provider == "github" && !repoRe.MatchString(req.Repo) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "repo must be owner/name for the github provider")
		return
	}
	if req.BaseBranch == "" {
		req.BaseBranch = "main"
	}
	if len(req.BaseBranch) > 128 || strings.ContainsAny(req.BaseBranch, " \t\r\n") {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "invalid base_branch")
		return
	}
	doc, ok := s.loadDoc(r.Context(), p, "findings", id)
	if !ok {
		writeError(w, http.StatusNotFound, "FINDING_NOT_FOUND", "finding not found")
		return
	}
	actor := "user:" + p.Username
	s.enqueue(w, r, "remediate", doc.TenantID, doc.EngagementID, map[string]any{
		"finding_id": id, "source_asset": req.SourceAsset, "source_root": req.SourceRoot,
		"publish": req.Publish, "provider": req.Provider, "repo": req.Repo,
		"base_branch": req.BaseBranch, "actor": actor, "requested_by": actor,
	})
}

type retestRequest struct {
	SourceAsset string `json:"source_asset"`
	SourceRoot  string `json:"source_root"`
	TargetURL   string `json:"target_url"`
	RunID       string `json:"run_id"`
}

func (s *Server) handleFindingRetest(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	var req retestRequest
	if err := decodeJSON(w, r, &req, 16<<10); err != nil {
		writeDecodeError(w, err)
		return
	}
	req.SourceAsset, req.SourceRoot, req.TargetURL = strings.TrimSpace(req.SourceAsset), strings.TrimSpace(req.SourceRoot), strings.TrimSpace(req.TargetURL)
	if req.SourceAsset == "" || req.SourceRoot == "" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "source_asset and source_root are required")
		return
	}
	if len(req.SourceAsset) > 256 || len(req.SourceRoot) > 2048 || len(req.TargetURL) > 2048 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "input is too long")
		return
	}
	if req.TargetURL != "" && !strings.HasPrefix(strings.ToLower(req.TargetURL), "http://") && !strings.HasPrefix(strings.ToLower(req.TargetURL), "https://") {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "target_url must be an http(s) URL")
		return
	}
	if req.RunID != "" && !runIDRe.MatchString(req.RunID) {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "run_id must be 4-80 letters, digits, dash, underscore")
		return
	}
	doc, ok := s.loadDoc(r.Context(), p, "findings", id)
	if !ok {
		writeError(w, http.StatusNotFound, "FINDING_NOT_FOUND", "finding not found")
		return
	}
	actor := "user:" + p.Username
	s.enqueue(w, r, "retest", doc.TenantID, doc.EngagementID, map[string]any{
		"finding_id": id, "source_asset": req.SourceAsset, "source_root": req.SourceRoot,
		"target_url": req.TargetURL, "run_id": req.RunID, "actor": actor, "requested_by": actor,
	})
}

func (s *Server) handleListRemediations(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	q := r.URL.Query()
	docs, err := s.listDocs(r.Context(), p, "remediations", q.Get("engagement_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list remediations")
		return
	}
	items := make([]map[string]any, 0)
	for _, d := range docs {
		if !isRemediationDoc(d) {
			continue
		}
		if fid := q.Get("finding_id"); fid != "" && fmt.Sprint(d.JSON["finding_id"]) != fid {
			continue
		}
		items = append(items, d.JSON)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["created_at"]) > fmt.Sprint(items[j]["created_at"])
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) handleGetRemediation(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	doc, ok := s.loadDoc(r.Context(), p, "remediations", r.PathValue("id"))
	if !ok || !isRemediationDoc(doc) {
		writeError(w, http.StatusNotFound, "REMEDIATION_NOT_FOUND", "remediation not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"remediation": doc.JSON})
}

// ---- actions and approvals ----------------------------------------------

func (s *Server) handleListActions(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	q := r.URL.Query()
	docs, err := s.listDocs(r.Context(), p, "actions", q.Get("engagement_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list actions")
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		if st := q.Get("status"); st != "" && fmt.Sprint(d.JSON["outcome"]) != st {
			continue
		}
		items = append(items, d.JSON)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["created_at"]) > fmt.Sprint(items[j]["created_at"])
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

type approveActionRequest struct {
	Strength   string `json:"strength"`
	TTLSeconds *int   `json:"ttl_seconds"`
}

func (s *Server) handleApproveAction(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	var req approveActionRequest
	if r.ContentLength != 0 {
		if err := decodeJSON(w, r, &req, 8<<10); err != nil {
			writeDecodeError(w, err)
			return
		}
	}
	if req.Strength == "" {
		req.Strength = "standard"
	}
	if req.Strength != "standard" && req.Strength != "strong" {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "strength must be standard or strong")
		return
	}
	ttl := 900
	if req.TTLSeconds != nil {
		ttl = *req.TTLSeconds
	}
	if ttl < 1 || ttl > 3600 {
		writeError(w, http.StatusBadRequest, "INVALID_INPUT", "ttl_seconds must be between 1 and 3600")
		return
	}
	doc, ok := s.loadDoc(r.Context(), p, "actions", id)
	if !ok {
		writeError(w, http.StatusNotFound, "ACTION_NOT_FOUND", "action not found")
		return
	}
	if tool, _ := doc.JSON["tool"].(string); tool == "" {
		writeError(w, http.StatusConflict, "ACTION_MALFORMED", "stored action has no tool")
		return
	}
	actor := "user:" + p.Username
	s.enqueue(w, r, "approve_action", doc.TenantID, doc.EngagementID, map[string]any{
		"action_id": id, "approved_by": actor, "strength": req.Strength,
		"ttl_seconds": ttl, "requested_by": actor,
	})
}

func (s *Server) handleListApprovals(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	docs, err := s.listDocs(r.Context(), p, "approvals", r.URL.Query().Get("engagement_id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list approvals")
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		items = append(items, d.JSON)
	}
	sort.SliceStable(items, func(i, j int) bool {
		return fmt.Sprint(items[i]["created_at"]) > fmt.Sprint(items[j]["created_at"])
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

// ---- jobs ----------------------------------------------------------------

func jobTimePtr(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return t.Format(time.RFC3339)
}

func publicJob(j store.Job) map[string]any {
	out := map[string]any{
		"job_id":           j.JobID,
		"kind":             j.Kind,
		"status":           j.Status,
		"attempts":         j.Attempts,
		"worker_id":        j.WorkerID,
		"tenant_id":        j.TenantID,
		"engagement_id":    j.EngagementID,
		"error":            j.Error,
		"started_at":       jobTimePtr(j.StartedAt),
		"finished_at":      jobTimePtr(j.FinishedAt),
		"lease_expires_at": jobTimePtr(j.LeaseExpiresAt),
		"fence_token":      j.FenceToken,
		"created_at":       nil,
	}
	if !j.CreatedAt.IsZero() {
		out["created_at"] = j.CreatedAt.Format(time.RFC3339)
	}
	return out
}

func (s *Server) handleGetJob(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if !jobIDRe.MatchString(id) {
		writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", "job not found")
		return
	}
	job, err := s.store.GetJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !canSeeTenant(p, job.TenantID)) {
		writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", "job not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not read job")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": publicJob(job)})
}

func (s *Server) handleRetryJob(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	id := r.PathValue("id")
	if !jobIDRe.MatchString(id) {
		writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", "job not found")
		return
	}
	job, err := s.store.GetJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !canSeeTenant(p, job.TenantID)) {
		writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", "job not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not read job")
		return
	}
	retried, err := s.store.RetryJob(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !canSeeTenant(p, retried.TenantID)) {
		writeError(w, http.StatusNotFound, "JOB_NOT_FOUND", "job not found")
		return
	}
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "JOB_NOT_FAILED", "only FAILED jobs can be retried")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not retry job")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id": retried.JobID, "status": "QUEUED", "job": publicJob(retried),
	})
}

// ---- events --------------------------------------------------------------

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	q := r.URL.Query()
	afterSeq, _ := strconv.ParseInt(q.Get("after_seq"), 10, 64)
	if afterSeq < 0 {
		afterSeq = 0
	}
	limit := queryLimit(r, 100, 500)
	tenant := p.TenantID
	if tenant == "" {
		tenant = "default"
	}
	events, err := s.store.ListEvents(r.Context(), store.EventQuery{
		TenantID: tenant, EngagementID: q.Get("engagement_id"), Type: q.Get("type"),
		AfterSeq: afterSeq, Limit: limit,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "could not list events")
		return
	}
	items := make([]map[string]any, 0, len(events))
	last := afterSeq
	for _, ev := range events {
		item := map[string]any{}
		for k, v := range ev.JSON {
			item[k] = v
		}
		item["seq"] = ev.Seq
		if _, ok := item["event_id"]; !ok {
			item["event_id"] = ev.EventID
		}
		if _, ok := item["type"]; !ok {
			item["type"] = ev.Type
		}
		items = append(items, item)
		last = ev.Seq
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next_after_seq": last})
}

// ---- console -------------------------------------------------------------

func (s *Server) handleConsole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "method not allowed")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "endpoint not found")
		return
	}
	root, err := filepath.Abs(s.cfg.ConsoleDir)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "CONSOLE_NOT_BUILT", "console build is not available")
		return
	}
	indexPath := filepath.Join(root, "index.html")
	if st, err := os.Stat(indexPath); err != nil || st.IsDir() {
		writeError(w, http.StatusServiceUnavailable, "CONSOLE_NOT_BUILT", "console build is not available; run npm run build in console/")
		return
	}
	rel := strings.TrimPrefix(filepath.Clean("/"+r.URL.Path), "/")
	candidate := filepath.Join(root, filepath.FromSlash(rel))
	absCandidate, _ := filepath.Abs(candidate)
	if !strings.HasPrefix(absCandidate, root+string(os.PathSeparator)) && absCandidate != root {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "not found")
		return
	}
	if st, err := os.Stat(absCandidate); err == nil && !st.IsDir() {
		http.ServeFile(w, r, absCandidate)
		return
	}
	// SPA fallback to index.html.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	http.ServeFile(w, r, indexPath)
}
