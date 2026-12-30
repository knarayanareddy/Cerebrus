-- AEGIS v2 Wave 4 migration 0004: local-account TOTP MFA state.
-- Additive and idempotent; safe upgrade from 0001..0003.
-- mfa_secret stores an AES-256-GCM envelope ("enc:v1:...") encrypted with the
-- operator-provided AEGIS_MFA_KEY (32 bytes, outside the database). Plaintext
-- seeds are never stored; enrollment/login fails closed when the key is absent.
-- SSE stream tickets are short-lived and held in control-plane process memory
-- (single-replica deployments); no database table is required.

ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret text NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_step bigint NOT NULL DEFAULT 0;

INSERT INTO schema_migrations (version) VALUES ('0004') ON CONFLICT (version) DO NOTHING;
