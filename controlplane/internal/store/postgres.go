package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore is the PostgreSQL implementation of Store. It reads and writes
// the same tables as migrations/0001_init.sql and the Python PostgresStore.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// OpenPostgres connects to PostgreSQL.
func OpenPostgres(ctx context.Context, dsn string) (*PostgresStore, error) {
	if dsn == "" {
		return nil, errors.New("empty database URL")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 1
	cfg.MaxConnLifetime = 30 * time.Minute
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// ApplySQLFile executes a migration file using the simple query protocol so
// multiple statements and dollar-quoted trigger bodies work.
func ApplySQLFile(ctx context.Context, pool *pgxpool.Pool, path string) error {
	sqlBytes, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx, string(sqlBytes), pgx.QueryExecModeSimpleProtocol)
	if err != nil {
		return fmt.Errorf("apply %s: %w", path, err)
	}
	return nil
}

// ApplyMigrationsFile applies migrations using this store's pool.
func (p *PostgresStore) ApplyMigrationsFile(ctx context.Context, path string) error {
	return ApplySQLFile(ctx, p.pool, path)
}

func (p *PostgresStore) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }
func (p *PostgresStore) Close()                         { p.pool.Close() }

func (p *PostgresStore) GetDoc(ctx context.Context, collection, id string) (Document, error) {
	const q = `SELECT obj_id, collection, tenant_id, engagement_id, json, updated_at
	           FROM documents WHERE collection = $1 AND obj_id = $2`
	var d Document
	var raw []byte
	err := p.pool.QueryRow(ctx, q, collection, id).Scan(&d.ID, &d.Collection, &d.TenantID, &d.EngagementID, &raw, &d.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Document{}, ErrNotFound
	}
	if err != nil {
		return Document{}, err
	}
	if err := json.Unmarshal(raw, &d.JSON); err != nil {
		return Document{}, fmt.Errorf("decode document: %w", err)
	}
	return d, nil
}

func (p *PostgresStore) ListDocs(ctx context.Context, collection, tenantID, engagementID string) ([]Document, error) {
	q := `SELECT obj_id, collection, tenant_id, engagement_id, json, updated_at
	      FROM documents WHERE collection = $1`
	args := []any{collection}
	if tenantID != "" {
		args = append(args, tenantID)
		q += fmt.Sprintf(" AND tenant_id = $%d", len(args))
	}
	if engagementID != "" {
		args = append(args, engagementID)
		q += fmt.Sprintf(" AND engagement_id = $%d", len(args))
	}
	q += " ORDER BY seq"
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Document
	for rows.Next() {
		var d Document
		var raw []byte
		if err := rows.Scan(&d.ID, &d.Collection, &d.TenantID, &d.EngagementID, &raw, &d.UpdatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &d.JSON); err != nil {
			return nil, fmt.Errorf("decode document: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListEvents(ctx context.Context, q EventQuery) ([]Event, error) {
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	sql := `SELECT seq, event_id, tenant_id, engagement_id, type, occurred_at, json
	        FROM events WHERE seq > $1`
	args := []any{q.AfterSeq}
	if q.TenantID != "" {
		args = append(args, q.TenantID)
		sql += fmt.Sprintf(" AND tenant_id = $%d", len(args))
	}
	if q.EngagementID != "" {
		args = append(args, q.EngagementID)
		sql += fmt.Sprintf(" AND engagement_id = $%d", len(args))
	}
	if q.Type != "" {
		args = append(args, q.Type)
		sql += fmt.Sprintf(" AND type = $%d", len(args))
	}
	args = append(args, limit)
	sql += fmt.Sprintf(" ORDER BY seq LIMIT $%d", len(args))
	rows, err := p.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var ev Event
		var raw []byte
		if err := rows.Scan(&ev.Seq, &ev.EventID, &ev.TenantID, &ev.EngagementID, &ev.Type, &ev.OccurredAt, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &ev.JSON); err != nil {
			return nil, fmt.Errorf("decode event: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (p *PostgresStore) LatestEventSeq(ctx context.Context) (int64, error) {
	var seq int64
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(MAX(seq), 0) FROM events`).Scan(&seq)
	return seq, err
}

func (p *PostgresStore) Stats(ctx context.Context) (Stats, error) {
	st := Stats{FindingsByStatus: map[string]int{}}
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM documents WHERE collection = 'runs' AND obj_id LIKE 'run\_%'`).Scan(&st.RunsTotal)
	rows, err := p.pool.Query(ctx, `SELECT COALESCE(json->>'status','UNKNOWN'), count(*) FROM documents WHERE collection = 'findings' GROUP BY 1`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			rows.Close()
			return st, err
		}
		st.FindingsByStatus[status] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return st, err
	}
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM documents WHERE collection = 'actions'`).Scan(&st.ActionsTotal)
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM documents WHERE collection = 'decisions' AND COALESCE(json->>'decision', json->'decision'->>'decision', '') = 'DENY'`).Scan(&st.DenialsTotal)
	_ = p.pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE status = 'QUEUED'`).Scan(&st.QueueDepth)
	_ = p.pool.QueryRow(ctx, `SELECT COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0) FROM outbox WHERE published_at IS NULL`).Scan(&st.OutboxLagSeconds)
	if st.OutboxLagSeconds < 0 {
		st.OutboxLagSeconds = 0
	}
	return st, nil
}

func (p *PostgresStore) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := p.pool.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

func (p *PostgresStore) CreateUser(ctx context.Context, u User) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO users(user_id, username, role, password_hash, created_at, disabled)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		u.UserID, u.Username, u.Role, u.PasswordHash, u.CreatedAt, u.Disabled)
	return err
}

func scanUser(row pgx.Row) (User, error) {
	var u User
	err := row.Scan(&u.UserID, &u.Username, &u.Role, &u.PasswordHash, &u.CreatedAt, &u.Disabled,
		&u.MFAEnabled, &u.MFASecret, &u.MFALastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

const userSelectColumns = `user_id, username, role, password_hash, created_at, disabled, mfa_enabled, mfa_secret, mfa_last_step`

func (p *PostgresStore) GetUserByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(p.pool.QueryRow(ctx,
		`SELECT `+userSelectColumns+` FROM users WHERE username = $1`, username))
}

func (p *PostgresStore) GetUserByID(ctx context.Context, id string) (User, error) {
	return scanUser(p.pool.QueryRow(ctx,
		`SELECT `+userSelectColumns+` FROM users WHERE user_id = $1`, id))
}

func (p *PostgresStore) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+userSelectColumns+` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (p *PostgresStore) SetUserMFA(ctx context.Context, userID, secret string, enabled bool, lastStep int64) error {
	tag, err := p.pool.Exec(ctx,
		`UPDATE users SET mfa_secret = $2, mfa_enabled = $3, mfa_last_step = $4 WHERE user_id = $1`,
		userID, secret, enabled, lastStep)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// AdvanceUserMFAStep increments the consumed TOTP step only when the supplied
// step is strictly newer, so concurrent or replayed codes are rejected.
func (p *PostgresStore) AdvanceUserMFAStep(ctx context.Context, userID string, step int64) (bool, error) {
	tag, err := p.pool.Exec(ctx,
		`UPDATE users SET mfa_last_step = $2 WHERE user_id = $1 AND mfa_last_step < $2`, userID, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (p *PostgresStore) CreateSession(ctx context.Context, s Session) error {
	_, err := p.pool.Exec(ctx,
		`INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES ($1, $2, $3, $4)`,
		s.TokenHash, s.UserID, s.CreatedAt, s.ExpiresAt)
	return err
}

func (p *PostgresStore) GetSession(ctx context.Context, tokenHash string) (Session, User, error) {
	var s Session
	var u User
	err := p.pool.QueryRow(ctx, `
		SELECT s.token_hash, s.user_id, s.created_at, s.expires_at, s.revoked_at,
		       u.user_id, u.username, u.role, u.password_hash, u.created_at, u.disabled,
		       u.mfa_enabled, u.mfa_secret, u.mfa_last_step
		FROM sessions s JOIN users u ON u.user_id = s.user_id
		WHERE s.token_hash = $1`, tokenHash).Scan(
		&s.TokenHash, &s.UserID, &s.CreatedAt, &s.ExpiresAt, &s.RevokedAt,
		&u.UserID, &u.Username, &u.Role, &u.PasswordHash, &u.CreatedAt, &u.Disabled,
		&u.MFAEnabled, &u.MFASecret, &u.MFALastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, User{}, ErrNotFound
	}
	return s, u, err
}

func (p *PostgresStore) RevokeSession(ctx context.Context, tokenHash string) error {
	_, err := p.pool.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL`, tokenHash)
	return err
}

func (p *PostgresStore) CreateAPIToken(ctx context.Context, t APIToken) error {
	if t.Scopes == nil {
		t.Scopes = []string{}
	}
	_, err := p.pool.Exec(ctx,
		`INSERT INTO api_tokens(token_hash, user_id, name, scopes, created_at, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		t.TokenHash, t.UserID, t.Name, t.Scopes, t.CreatedAt, t.ExpiresAt)
	return err
}

// APIToken.ID is not a column in the base schema; the token id is derived in
// the API layer from the hash prefix. See auth.TokenIDFromHash.

func (p *PostgresStore) ListAPITokens(ctx context.Context, userID string) ([]APIToken, error) {
	q := `SELECT token_hash, user_id, name, scopes, created_at, expires_at, revoked_at FROM api_tokens`
	args := []any{}
	if userID != "" {
		q += ` WHERE user_id = $1`
		args = append(args, userID)
	}
	q += ` ORDER BY created_at`
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var t APIToken
		if err := rows.Scan(&t.TokenHash, &t.UserID, &t.Name, &t.Scopes, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PostgresStore) RevokeAPIToken(ctx context.Context, id string, userID string) error {
	// Token ids are "tok_" + first 16 hex chars of the stored token hash.
	q := `UPDATE api_tokens SET revoked_at = now() WHERE left(token_hash, 16) = $1 AND revoked_at IS NULL`
	args := []any{trimTokenID(id)}
	if userID != "" {
		q += ` AND user_id = $2`
		args = append(args, userID)
	}
	tag, err := p.pool.Exec(ctx, q, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) ResolveAPIToken(ctx context.Context, tokenHash string) (APIToken, User, error) {
	var t APIToken
	var u User
	err := p.pool.QueryRow(ctx, `
		SELECT t.token_hash, t.user_id, t.name, t.scopes, t.created_at, t.expires_at, t.revoked_at,
		       u.user_id, u.username, u.role, u.password_hash, u.created_at, u.disabled,
		       u.mfa_enabled, u.mfa_secret, u.mfa_last_step
		FROM api_tokens t JOIN users u ON u.user_id = t.user_id
		WHERE t.token_hash = $1`, tokenHash).Scan(
		&t.TokenHash, &t.UserID, &t.Name, &t.Scopes, &t.CreatedAt, &t.ExpiresAt, &t.RevokedAt,
		&u.UserID, &u.Username, &u.Role, &u.PasswordHash, &u.CreatedAt, &u.Disabled,
		&u.MFAEnabled, &u.MFASecret, &u.MFALastStep)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIToken{}, User{}, ErrNotFound
	}
	return t, u, err
}

func (p *PostgresStore) EnqueueJob(ctx context.Context, j Job) error {
	payload, err := json.Marshal(j.Payload)
	if err != nil {
		return err
	}
	if j.Status == "" {
		j.Status = "QUEUED"
	}
	_, err = p.pool.Exec(ctx,
		`INSERT INTO jobs(job_id, kind, tenant_id, engagement_id, payload, status, attempts, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		j.JobID, j.Kind, j.TenantID, j.EngagementID, payload, j.Status, j.Attempts, j.CreatedAt)
	return err
}

func (p *PostgresStore) GetJob(ctx context.Context, id string) (Job, error) {
	var j Job
	var raw []byte
	// to_jsonb(jobs) reads lease_expires_at when the migration that adds it has
	// run and yields NULL when it has not, so this works across both schemas.
	err := p.pool.QueryRow(ctx,
		`SELECT job_id, kind, COALESCE(tenant_id,''), COALESCE(engagement_id,''), payload, status,
		        COALESCE(worker_id,''), attempts, created_at, started_at, finished_at, COALESCE(error,''),
		        (to_jsonb(jobs)->>'lease_expires_at')::timestamptz,
		        COALESCE((to_jsonb(jobs)->>'fence_token')::bigint, 0)
		 FROM jobs WHERE job_id = $1`, id).Scan(
		&j.JobID, &j.Kind, &j.TenantID, &j.EngagementID, &raw, &j.Status,
		&j.WorkerID, &j.Attempts, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &j.Error, &j.LeaseExpiresAt,
		&j.FenceToken)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, err
	}
	if err := json.Unmarshal(raw, &j.Payload); err != nil {
		return Job{}, err
	}
	return j, nil
}

// RetryJob requeues a FAILED job. The update is conditional on status so two
// concurrent retries cannot both succeed.
func (p *PostgresStore) RetryJob(ctx context.Context, id string) (Job, error) {
	var hasLease, hasFence bool
	if err := p.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'jobs' AND column_name = 'lease_expires_at'),
		        EXISTS (SELECT 1 FROM information_schema.columns
		 WHERE table_schema = current_schema() AND table_name = 'jobs' AND column_name = 'fence_token')`,
	).Scan(&hasLease, &hasFence); err != nil {
		return Job{}, err
	}
	q := `UPDATE jobs SET status = 'QUEUED', attempts = 0, worker_id = NULL,
	        started_at = NULL, finished_at = NULL, error = NULL`
	if hasLease {
		q += `, lease_expires_at = NULL`
	}
	if hasFence {
		// Bump the fence token so any late worker from the failed attempt can
		// no longer finish or write state for this job.
		q += `, fence_token = fence_token + 1`
	}
	q += ` WHERE job_id = $1 AND status = 'FAILED'`
	tag, err := p.pool.Exec(ctx, q, id)
	if err != nil {
		return Job{}, err
	}
	if tag.RowsAffected() == 0 {
		if _, err := p.GetJob(ctx, id); err != nil {
			return Job{}, err
		}
		return Job{}, ErrConflict
	}
	return p.GetJob(ctx, id)
}

// Notify opens a dedicated connection, issues LISTEN aegis_events, and returns a
// channel that receives a value when the trigger fires. It closes when ctx ends.
func (p *PostgresStore) Notify(ctx context.Context) (<-chan struct{}, error) {
	conn, err := p.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Exec(ctx, "LISTEN aegis_events"); err != nil {
		conn.Release()
		return nil, err
	}
	ch := make(chan struct{}, 16)
	go func() {
		defer conn.Release()
		for {
			_, err := conn.Conn().WaitForNotification(ctx)
			if err != nil {
				return
			}
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}()
	return ch, nil
}

func trimTokenID(id string) string {
	const prefix = "tok_"
	if len(id) > len(prefix) && id[:len(prefix)] == prefix {
		return id[len(prefix):]
	}
	return id
}
