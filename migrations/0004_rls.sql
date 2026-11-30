-- +goose Up
-- Row-level security: least-privilege runtime cannot bypass; scope enforced
-- via transaction-local settings (logging.org_id/app_id/env).
-- NOTE: policies are permissive WITH check against current_setting; the
-- application ALSO enforces scope server-side (defense in depth).
ALTER TABLE logging.applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.services ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.activity_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.business_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.log_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.delivery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.dead_letters ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.export_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.integrity_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE logging.archive_manifests ENABLE ROW LEVEL SECURITY;

-- Runtime roles (created if missing; safe on Supabase when run by owner).
-- +goose StatementBegin
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='logging_api') THEN
    CREATE ROLE logging_api NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='logging_worker') THEN
    CREATE ROLE logging_worker NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='logging_migrator') THEN
    CREATE ROLE logging_migrator NOLOGIN;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='logging_reader') THEN
    CREATE ROLE logging_reader NOLOGIN;
  END IF;
END $$;
-- +goose StatementEnd

GRANT USAGE ON SCHEMA logging TO logging_api, logging_worker, logging_reader;
GRANT SELECT, INSERT ON ALL TABLES IN SCHEMA logging TO logging_api;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA logging TO logging_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA logging TO logging_worker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA logging TO logging_worker;
GRANT SELECT ON ALL TABLES IN SCHEMA logging TO logging_reader;

-- RLS policies: rows visible only when scope matches session context.
-- Admin/migrator (table owner) bypasses RLS by design; runtime roles do not.
CREATE POLICY api_isolation ON logging.audit_events
  USING (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true))
  WITH CHECK (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true));
CREATE POLICY api_isolation ON logging.activity_events
  USING (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true))
  WITH CHECK (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true));
CREATE POLICY api_isolation ON logging.security_events
  USING (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true))
  WITH CHECK (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true));
CREATE POLICY api_isolation ON logging.business_events
  USING (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true))
  WITH CHECK (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true));
CREATE POLICY api_isolation ON logging.log_entries
  USING (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true))
  WITH CHECK (organization_id = current_setting('logging.org_id', true)
     AND application_id = current_setting('logging.app_id', true));

-- Audit append-only for runtime roles: policy-independent trigger
-- (RLS alone cannot deny writes for table owner in tests).
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION logging.deny_audit_mutation() RETURNS trigger AS $$
BEGIN
  IF current_setting('logging.allow_audit_mutation', true) IS DISTINCT FROM 'on' THEN
    RAISE EXCEPTION 'audit records are append-only';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_audit_no_update ON logging.audit_events;
CREATE TRIGGER trg_audit_no_update BEFORE UPDATE OR DELETE ON logging.audit_events
  FOR EACH ROW EXECUTE FUNCTION logging.deny_audit_mutation();

-- +goose Down
DROP TRIGGER IF EXISTS trg_audit_no_update ON logging.audit_events;
DROP FUNCTION IF EXISTS logging.deny_audit_mutation();
DROP POLICY IF EXISTS api_isolation ON logging.audit_events;
DROP POLICY IF EXISTS api_isolation ON logging.activity_events;
DROP POLICY IF EXISTS api_isolation ON logging.security_events;
DROP POLICY IF EXISTS api_isolation ON logging.business_events;
DROP POLICY IF EXISTS api_isolation ON logging.log_entries;

