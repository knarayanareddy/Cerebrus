// Package store defines the persistence contract used by the AEGIS control plane.
// The concrete PostgreSQL implementation matches migrations/0001_init.sql.
package store

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned when a document or row does not exist.
var ErrNotFound = errors.New("not found")

// ErrConflict is returned when a row exists but its state does not allow the operation.
var ErrConflict = errors.New("conflict")

// Document is one row of the documents collection table.
type Document struct {
	ID           string
	Collection   string
	TenantID     string
	EngagementID string
	JSON         map[string]any
	UpdatedAt    time.Time
}

// Event is one row of the append-only events table.
type Event struct {
	Seq          int64
	EventID      string
	TenantID     string
	EngagementID string
	Type         string
	OccurredAt   time.Time
	JSON         map[string]any
}

// EventQuery filters the event log.
type EventQuery struct {
	TenantID     string
	EngagementID string
	Type         string
	AfterSeq     int64
	Limit        int
}

// User is a control-plane account.
type User struct {
	UserID       string
	Username     string
	Role         string
	PasswordHash string
	CreatedAt    time.Time
	Disabled     bool
	MFAEnabled   bool
	MFASecret    string
	MFALastStep  int64
}

// Session is an opaque login session (only the token hash is stored).
type Session struct {
	TokenHash string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
}

// APIToken is a scoped bearer token (only the token hash is stored).
type APIToken struct {
	ID        string
	TokenHash string
	UserID    string
	Name      string
	Scopes    []string
	CreatedAt time.Time
	ExpiresAt *time.Time
	RevokedAt *time.Time
}

// Job is one queued worker job.
type Job struct {
	JobID          string
	Kind           string
	TenantID       string
	EngagementID   string
	Payload        map[string]any
	Status         string
	WorkerID       string
	Attempts       int
	CreatedAt      time.Time
	StartedAt      *time.Time
	FinishedAt     *time.Time
	LeaseExpiresAt *time.Time
	FenceToken     int64
	Error          string
}

// Stats are the values exposed on /metrics.
type Stats struct {
	RunsTotal        int
	FindingsByStatus map[string]int
	ActionsTotal     int
	DenialsTotal     int
	QueueDepth       int
	OutboxLagSeconds float64
}

// Store is the persistence interface used by the HTTP API and the auth layer.
type Store interface {
	Ping(ctx context.Context) error
	Close()

	GetDoc(ctx context.Context, collection, id string) (Document, error)
	ListDocs(ctx context.Context, collection, tenantID, engagementID string) ([]Document, error)

	ListEvents(ctx context.Context, q EventQuery) ([]Event, error)
	LatestEventSeq(ctx context.Context) (int64, error)
	Stats(ctx context.Context) (Stats, error)

	CountUsers(ctx context.Context) (int, error)
	CreateUser(ctx context.Context, u User) error
	GetUserByUsername(ctx context.Context, username string) (User, error)
	GetUserByID(ctx context.Context, id string) (User, error)
	ListUsers(ctx context.Context) ([]User, error)
	SetUserMFA(ctx context.Context, userID, secret string, enabled bool, lastStep int64) error
	AdvanceUserMFAStep(ctx context.Context, userID string, step int64) (bool, error)

	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, tokenHash string) (Session, User, error)
	RevokeSession(ctx context.Context, tokenHash string) error

	CreateAPIToken(ctx context.Context, t APIToken) error
	ListAPITokens(ctx context.Context, userID string) ([]APIToken, error)
	RevokeAPIToken(ctx context.Context, id string, userID string) error
	ResolveAPIToken(ctx context.Context, tokenHash string) (APIToken, User, error)

	EnqueueJob(ctx context.Context, j Job) error
	GetJob(ctx context.Context, id string) (Job, error)
	RetryJob(ctx context.Context, id string) (Job, error)
}

// EventNotifier is implemented by stores that can wake SSE handlers on new events.
type EventNotifier interface {
	Notify(ctx context.Context) (<-chan struct{}, error)
}
