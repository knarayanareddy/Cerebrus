-- V3-07: audit_gaps markers are append-only like decisions and events.
-- Applied idempotently by PostgresStore._ensure_schema on every new connection
-- so the existing schema_migrations version expectations stay unchanged.
CREATE OR REPLACE FUNCTION aegis_audit_gaps_block_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_gaps are append-only';
END;
$$;

DROP TRIGGER IF EXISTS audit_gaps_immutable ON documents;
CREATE TRIGGER audit_gaps_immutable
    BEFORE UPDATE OR DELETE ON documents
    FOR EACH ROW WHEN (OLD.collection = 'audit_gaps')
    EXECUTE FUNCTION aegis_audit_gaps_block_mutation();
