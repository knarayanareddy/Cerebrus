-- AEGIS v2 Wave 2 migration 0002: job fencing tokens, durable side-effect
-- records, and idempotent outbox delivery receipts.
-- Idempotent: safe to apply more than once. Safe upgrade from 0001.

-- Monotonic per-job fence token. Every claim, reclaim and control-plane retry
-- increments it, so a worker that lost its lease can no longer write job,
-- finding, approval, remediation, run or side-effect state.
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS fence_token bigint NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_jobs_fence ON jobs (job_id, fence_token);

-- Durable record of external side effects (for example GitHub draft PRs),
-- keyed by a deterministic idempotency key. A retry that sees a COMPLETED
-- key returns the stored result instead of repeating the side effect.
CREATE TABLE IF NOT EXISTS job_side_effects (
    idempotency_key text PRIMARY KEY,
    kind text NOT NULL,
    job_id text,
    tenant_id text NOT NULL DEFAULT '',
    engagement_id text NOT NULL DEFAULT '',
    request_hash text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'STARTED'
        CHECK (status IN ('STARTED', 'COMPLETED', 'FAILED')),
    result jsonb,
    error text,
    attempts integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_job_side_effects_engagement
    ON job_side_effects (kind, engagement_id);

-- Durable outbox delivery receipts per consumer. A duplicate delivery for the
-- same (consumer, event_id) is ignored instead of running the handler twice.
CREATE TABLE IF NOT EXISTS outbox_deliveries (
    consumer text NOT NULL,
    event_id text NOT NULL REFERENCES events (event_id),
    status text NOT NULL DEFAULT 'STARTED'
        CHECK (status IN ('STARTED', 'DONE', 'FAILED')),
    result jsonb,
    error text,
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    claimed_at timestamptz NOT NULL DEFAULT now(),
    processed_at timestamptz,
    PRIMARY KEY (consumer, event_id)
);

-- Idempotent upgrade for databases created with the first 0002 draft.
ALTER TABLE outbox_deliveries ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0;
ALTER TABLE outbox_deliveries ADD COLUMN IF NOT EXISTS max_attempts integer NOT NULL DEFAULT 3;

INSERT INTO schema_migrations (version) VALUES ('0002') ON CONFLICT (version) DO NOTHING;
