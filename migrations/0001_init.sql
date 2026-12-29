-- AEGIS v1.0 initial PostgreSQL schema (PostgreSQL 16 + pgvector).
-- Idempotent: safe to apply more than once. Applied by aegis.pgstore and by the
-- Go control plane. Append-only tables are enforced by triggers in the database.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version text PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS documents (
    seq bigserial NOT NULL,
    collection text NOT NULL,
    obj_id text NOT NULL,
    tenant_id text NOT NULL DEFAULT '',
    engagement_id text NOT NULL DEFAULT '',
    json jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (collection, obj_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_documents_seq ON documents (seq);
CREATE INDEX IF NOT EXISTS idx_documents_collection
    ON documents (collection, tenant_id, engagement_id);

CREATE TABLE IF NOT EXISTS events (
    seq bigserial PRIMARY KEY,
    event_id text NOT NULL UNIQUE,
    tenant_id text NOT NULL DEFAULT '',
    engagement_id text NOT NULL DEFAULT '',
    type text NOT NULL,
    occurred_at timestamptz NOT NULL,
    json jsonb NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_engagement ON events (engagement_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_type ON events (type, seq);

CREATE TABLE IF NOT EXISTS outbox (
    seq bigserial PRIMARY KEY,
    event_id text NOT NULL UNIQUE REFERENCES events (event_id),
    topic text NOT NULL DEFAULT 'events',
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    attempts integer NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_outbox_unpublished
    ON outbox (seq) WHERE published_at IS NULL;

CREATE TABLE IF NOT EXISTS jobs (
    job_id text PRIMARY KEY,
    kind text NOT NULL,
    tenant_id text,
    engagement_id text,
    payload jsonb NOT NULL,
    status text NOT NULL DEFAULT 'QUEUED'
        CHECK (status IN ('QUEUED', 'RUNNING', 'DONE', 'FAILED', 'CANCELLED')),
    worker_id text,
    attempts integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    error text,
    lease_expires_at timestamptz
);

-- Idempotent upgrade for databases created before job leases were added.
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS lease_expires_at timestamptz;

CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs (status, created_at, job_id);
CREATE INDEX IF NOT EXISTS idx_jobs_lease
    ON jobs (lease_expires_at) WHERE status = 'RUNNING';

CREATE TABLE IF NOT EXISTS users (
    user_id text PRIMARY KEY,
    username text NOT NULL UNIQUE,
    role text NOT NULL CHECK (role IN ('admin', 'operator', 'approver', 'viewer')),
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    disabled boolean NOT NULL DEFAULT false
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash text PRIMARY KEY,
    user_id text NOT NULL REFERENCES users (user_id),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_hash text PRIMARY KEY,
    user_id text NOT NULL REFERENCES users (user_id),
    name text NOT NULL,
    scopes text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    revoked_at timestamptz
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens (user_id);

CREATE TABLE IF NOT EXISTS memories (
    memory_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    engagement_id text NOT NULL DEFAULT '',
    kind text NOT NULL,
    content text NOT NULL,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    embedding vector(64),
    source_run_id text,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_memories_tenant
    ON memories (tenant_id, engagement_id);

-- ---------------------------------------------------------------------------
-- Append-only triggers
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION aegis_events_block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'events are append-only';
END;
$$;

DROP TRIGGER IF EXISTS events_immutable ON events;
CREATE TRIGGER events_immutable
    BEFORE UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION aegis_events_block_mutation();

CREATE OR REPLACE FUNCTION aegis_events_outbox() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO outbox (event_id, topic, payload)
    VALUES (NEW.event_id, 'events', NEW.json);
    PERFORM pg_notify('aegis_events', NEW.event_id);
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS events_outbox ON events;
CREATE TRIGGER events_outbox
    AFTER INSERT ON events
    FOR EACH ROW EXECUTE FUNCTION aegis_events_outbox();

CREATE OR REPLACE FUNCTION aegis_decisions_block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'decisions are append-only';
END;
$$;

DROP TRIGGER IF EXISTS decisions_immutable ON documents;
CREATE TRIGGER decisions_immutable
    BEFORE UPDATE OR DELETE ON documents
    FOR EACH ROW WHEN (OLD.collection = 'decisions')
    EXECUTE FUNCTION aegis_decisions_block_mutation();

INSERT INTO schema_migrations (version) VALUES ('0001') ON CONFLICT (version) DO NOTHING;
