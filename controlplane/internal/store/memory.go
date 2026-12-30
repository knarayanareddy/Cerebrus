package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// MemoryStore is a thread-safe in-memory Store for tests and local demos.
type MemoryStore struct {
	mu       sync.Mutex
	docs     map[string]map[string]Document // collection -> id -> doc
	events   []Event
	nextSeq  int64
	users    map[string]User
	sessions map[string]Session
	tokens   map[string]APIToken
	jobs     map[string]Job
	now      func() time.Time
	NotifyCh chan struct{}
	FailPing bool // tests can force readiness failure
}

// NewMemoryStore creates an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		docs:     map[string]map[string]Document{},
		users:    map[string]User{},
		sessions: map[string]Session{},
		tokens:   map[string]APIToken{},
		jobs:     map[string]Job{},
		now:      func() time.Time { return time.Now().UTC() },
		NotifyCh: make(chan struct{}, 16),
	}
}

func (m *MemoryStore) Ping(ctx context.Context) error {
	if m.FailPing {
		return fmt.Errorf("ping failed")
	}
	return nil
}

func (m *MemoryStore) Close() {}

// PutDoc inserts or replaces a document. Used by tests.
func (m *MemoryStore) PutDoc(collection, id, tenantID, engagementID string, doc map[string]any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.docs[collection] == nil {
		m.docs[collection] = map[string]Document{}
	}
	cp := cloneMap(doc)
	m.docs[collection][id] = Document{
		ID: id, Collection: collection, TenantID: tenantID,
		EngagementID: engagementID, JSON: cp, UpdatedAt: m.now(),
	}
}

// AppendEvent appends an event. Used by tests.
func (m *MemoryStore) AppendEvent(ev Event) Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextSeq++
	ev.Seq = m.nextSeq
	if ev.EventID == "" {
		ev.EventID = fmt.Sprintf("evt_test_%d", ev.Seq)
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = m.now()
	}
	if ev.TenantID == "" {
		ev.TenantID = "default"
	}
	ev.JSON = cloneMap(ev.JSON)
	if ev.JSON == nil {
		ev.JSON = map[string]any{}
	}
	if _, ok := ev.JSON["event_id"]; !ok {
		ev.JSON["event_id"] = ev.EventID
	}
	m.events = append(m.events, ev)
	select {
	case m.NotifyCh <- struct{}{}:
	default:
	}
	return ev
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func (m *MemoryStore) GetDoc(ctx context.Context, collection, id string) (Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if coll, ok := m.docs[collection]; ok {
		if d, ok := coll[id]; ok {
			d.JSON = cloneMap(d.JSON)
			return d, nil
		}
	}
	return Document{}, ErrNotFound
}

func (m *MemoryStore) ListDocs(ctx context.Context, collection, tenantID, engagementID string) ([]Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Document
	for _, d := range m.docs[collection] {
		if tenantID != "" && d.TenantID != tenantID {
			continue
		}
		if engagementID != "" && d.EngagementID != engagementID {
			continue
		}
		d.JSON = cloneMap(d.JSON)
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.Before(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemoryStore) ListEvents(ctx context.Context, q EventQuery) ([]Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []Event
	for _, ev := range m.events {
		if ev.Seq <= q.AfterSeq {
			continue
		}
		if q.TenantID != "" && ev.TenantID != q.TenantID {
			continue
		}
		if q.EngagementID != "" && ev.EngagementID != q.EngagementID {
			continue
		}
		if q.Type != "" && ev.Type != q.Type {
			continue
		}
		ev.JSON = cloneMap(ev.JSON)
		out = append(out, ev)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *MemoryStore) LatestEventSeq(ctx context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nextSeq, nil
}

func (m *MemoryStore) Stats(ctx context.Context) (Stats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Stats{FindingsByStatus: map[string]int{}}
	for id, d := range m.docs["runs"] {
		if strings.HasPrefix(id, "run_") {
			st.RunsTotal++
		}
		_ = d
	}
	for _, d := range m.docs["findings"] {
		status, _ := d.JSON["status"].(string)
		if status == "" {
			status = "UNKNOWN"
		}
		st.FindingsByStatus[status]++
	}
	st.ActionsTotal = len(m.docs["actions"])
	for _, d := range m.docs["decisions"] {
		if fmt.Sprint(d.JSON["decision"]) == "DENY" {
			st.DenialsTotal++
		}
	}
	for _, j := range m.jobs {
		if j.Status == "QUEUED" {
			st.QueueDepth++
		}
	}
	return st, nil
}

func (m *MemoryStore) CountUsers(ctx context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.users), nil
}

func (m *MemoryStore) CreateUser(ctx context.Context, u User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.users {
		if existing.Username == u.Username {
			return fmt.Errorf("duplicate username")
		}
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = m.now()
	}
	m.users[u.UserID] = u
	return nil
}

func (m *MemoryStore) GetUserByUsername(ctx context.Context, username string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			return u, nil
		}
	}
	return User{}, ErrNotFound
}

func (m *MemoryStore) GetUserByID(ctx context.Context, id string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[id]; ok {
		return u, nil
	}
	return User{}, ErrNotFound
}

func (m *MemoryStore) SetUserMFA(ctx context.Context, userID, secret string, enabled bool, lastStep int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.MFASecret = secret
	u.MFAEnabled = enabled
	u.MFALastStep = lastStep
	m.users[userID] = u
	return nil
}

// AdvanceUserMFAStep atomically records a used TOTP step. It returns false when
// the step was already used (or is older), which blocks code replay.
func (m *MemoryStore) AdvanceUserMFAStep(ctx context.Context, userID string, step int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return false, ErrNotFound
	}
	if step <= u.MFALastStep {
		return false, nil
	}
	u.MFALastStep = step
	m.users[userID] = u
	return true, nil
}

func (m *MemoryStore) ListUsers(ctx context.Context) ([]User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]User, 0, len(m.users))
	for _, u := range m.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out, nil
}

func (m *MemoryStore) CreateSession(ctx context.Context, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s.CreatedAt.IsZero() {
		s.CreatedAt = m.now()
	}
	m.sessions[s.TokenHash] = s
	return nil
}

func (m *MemoryStore) GetSession(ctx context.Context, tokenHash string) (Session, User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[tokenHash]
	if !ok {
		return Session{}, User{}, ErrNotFound
	}
	u, ok := m.users[s.UserID]
	if !ok {
		return Session{}, User{}, ErrNotFound
	}
	return s, u, nil
}

func (m *MemoryStore) RevokeSession(ctx context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[tokenHash]; ok {
		t := m.now()
		s.RevokedAt = &t
		m.sessions[tokenHash] = s
	}
	return nil
}

func (m *MemoryStore) CreateAPIToken(ctx context.Context, t APIToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = m.now()
	}
	m.tokens[t.ID] = t
	return nil
}

func (m *MemoryStore) ListAPITokens(ctx context.Context, userID string) ([]APIToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]APIToken, 0)
	for _, t := range m.tokens {
		if userID == "" || t.UserID == userID {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) RevokeAPIToken(ctx context.Context, id string, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[id]
	if !ok {
		return ErrNotFound
	}
	if userID != "" && t.UserID != userID {
		return ErrNotFound
	}
	now := m.now()
	t.RevokedAt = &now
	m.tokens[id] = t
	return nil
}

func (m *MemoryStore) ResolveAPIToken(ctx context.Context, tokenHash string) (APIToken, User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.TokenHash == tokenHash {
			u, ok := m.users[t.UserID]
			if !ok {
				return APIToken{}, User{}, ErrNotFound
			}
			return t, u, nil
		}
	}
	return APIToken{}, User{}, ErrNotFound
}

func (m *MemoryStore) EnqueueJob(ctx context.Context, j Job) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j.CreatedAt.IsZero() {
		j.CreatedAt = m.now()
	}
	if j.Status == "" {
		j.Status = "QUEUED"
	}
	j.Payload = cloneMap(j.Payload)
	m.jobs[j.JobID] = j
	return nil
}

func (m *MemoryStore) GetJob(ctx context.Context, id string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if j, ok := m.jobs[id]; ok {
		j.Payload = cloneMap(j.Payload)
		return j, nil
	}
	return Job{}, ErrNotFound
}

// RetryJob requeues a FAILED job with cleared attempts, worker, lease and error.
func (m *MemoryStore) RetryJob(ctx context.Context, id string) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	if !ok {
		return Job{}, ErrNotFound
	}
	if j.Status != "FAILED" {
		return Job{}, ErrConflict
	}
	j.Status = "QUEUED"
	j.Attempts = 0
	j.WorkerID = ""
	j.StartedAt = nil
	j.FinishedAt = nil
	j.LeaseExpiresAt = nil
	j.FenceToken++
	j.Error = ""
	m.jobs[id] = j
	j.Payload = cloneMap(j.Payload)
	return j, nil
}

// Jobs returns a copy of queued jobs (tests).
func (m *MemoryStore) Jobs() []Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		j.Payload = cloneMap(j.Payload)
		out = append(out, j)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Notify satisfies EventNotifier.
func (m *MemoryStore) Notify(ctx context.Context) (<-chan struct{}, error) {
	return m.NotifyCh, nil
}
