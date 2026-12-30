-- AEGIS v2 Wave 3 migration 0003: planner goals/intents/facts, evidence links,
-- exploration anchors, embedding versions, proxy receipts and browser events.
-- Idempotent: safe to apply more than once. Safe upgrade from 0002.

CREATE TABLE IF NOT EXISTS planner_goals (
    goal_id text PRIMARY KEY,
    tenant_id text NOT NULL DEFAULT 'default',
    engagement_id text NOT NULL,
    run_id text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'ACTIVE', 'BLOCKED', 'COMPLETED', 'FAILED', 'CANCELLED')),
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_planner_goals_scope
    ON planner_goals (tenant_id, engagement_id, run_id);

CREATE TABLE IF NOT EXISTS planner_intents (
    intent_id text PRIMARY KEY,
    goal_id text NOT NULL DEFAULT '',
    tenant_id text NOT NULL DEFAULT 'default',
    engagement_id text NOT NULL,
    run_id text NOT NULL DEFAULT '',
    kind text NOT NULL DEFAULT '',
    tool text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'PENDING',
    depends_on jsonb NOT NULL DEFAULT '[]'::jsonb,
    lease_owner text,
    lease_expires_at timestamptz,
    fence_token bigint NOT NULL DEFAULT 0,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    priority integer NOT NULL DEFAULT 0,
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_planner_intents_scope
    ON planner_intents (tenant_id, engagement_id, goal_id, status);
CREATE INDEX IF NOT EXISTS idx_planner_intents_lease
    ON planner_intents (status, lease_expires_at);

CREATE TABLE IF NOT EXISTS planner_facts (
    fact_id text PRIMARY KEY,
    tenant_id text NOT NULL DEFAULT 'default',
    engagement_id text NOT NULL,
    goal_id text NOT NULL DEFAULT '',
    intent_id text NOT NULL DEFAULT '',
    action_id text NOT NULL,
    kind text NOT NULL DEFAULT 'observation',
    asset text NOT NULL DEFAULT '',
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_planner_facts_scope
    ON planner_facts (tenant_id, engagement_id, goal_id, created_at);

CREATE TABLE IF NOT EXISTS planner_evidence_links (
    fact_id text NOT NULL REFERENCES planner_facts (fact_id) ON DELETE CASCADE,
    evidence_id text NOT NULL,
    action_id text NOT NULL,
    tenant_id text NOT NULL DEFAULT 'default',
    engagement_id text NOT NULL,
    sha256 text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (fact_id, evidence_id)
);
CREATE INDEX IF NOT EXISTS idx_planner_evidence_links_evidence
    ON planner_evidence_links (tenant_id, engagement_id, evidence_id);

CREATE TABLE IF NOT EXISTS asset_anchors (
    anchor_id text PRIMARY KEY,
    tenant_id text NOT NULL DEFAULT 'default',
    engagement_id text NOT NULL,
    asset text NOT NULL,
    anchor text NOT NULL,
    kind text NOT NULL DEFAULT 'asset',
    data jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_asset_anchors_scope
    ON asset_anchors (tenant_id, engagement_id, asset);

CREATE TABLE IF NOT EXISTS embedding_versions (
    tenant_id text NOT NULL DEFAULT 'default',
    embedding_version text NOT NULL,
    model text NOT NULL,
    provider text NOT NULL DEFAULT 'hashed',
    dimensions integer NOT NULL CHECK (dimensions > 0),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'superseded')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, embedding_version)
);

CREATE TABLE IF NOT EXISTS proxy_receipts (
    receipt_id text PRIMARY KEY,
    tenant_id text NOT NULL DEFAULT 'default',
    engagement_id text NOT NULL,
    method text NOT NULL,
    scheme text NOT NULL DEFAULT 'http',
    host text NOT NULL,
    port integer,
    path text NOT NULL DEFAULT '/',
    status_code integer,
    request_body_sha256 text NOT NULL DEFAULT '',
    response_body_sha256 text NOT NULL DEFAULT '',
    redacted boolean NOT NULL DEFAULT true,
    blocked boolean NOT NULL DEFAULT false,
    reason_code text,
    evidence_id text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_proxy_receipts_scope
    ON proxy_receipts (tenant_id, engagement_id, created_at);

CREATE TABLE IF NOT EXISTS browser_events (
    event_id text PRIMARY KEY,
    tenant_id text NOT NULL DEFAULT 'default',
    engagement_id text NOT NULL,
    session_id text NOT NULL DEFAULT '',
    action text NOT NULL DEFAULT '',
    url_sha256 text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT '',
    evidence_id text,
    data jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_browser_events_scope
    ON browser_events (tenant_id, engagement_id, session_id);

-- V2-09 memory versioning parity for the optional PostgreSQL/pgvector store.
-- Existing v1.0 rows are treated as the legacy hashed-64 embedding version.
ALTER TABLE memories ADD COLUMN IF NOT EXISTS embedding_version text NOT NULL
    DEFAULT 'hashed:hashed-bag-of-words-v1:64';
ALTER TABLE memories ADD COLUMN IF NOT EXISTS embedding_model text NOT NULL
    DEFAULT 'hashed-bag-of-words-v1';
ALTER TABLE memories ADD COLUMN IF NOT EXISTS dimensions integer NOT NULL DEFAULT 64;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS validity text NOT NULL DEFAULT 'active';
ALTER TABLE memories ADD COLUMN IF NOT EXISTS invalidated_at timestamptz;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS invalidated_by text;
ALTER TABLE memories ADD COLUMN IF NOT EXISTS invalidated_reason text;
-- Allow provider embeddings with dimensions other than 64; version/dimensions
-- columns carry the fail-closed check.
ALTER TABLE memories ALTER COLUMN embedding TYPE vector;

INSERT INTO schema_migrations (version) VALUES ('0003') ON CONFLICT (version) DO NOTHING;
