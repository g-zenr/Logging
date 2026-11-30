-- +goose Up
CREATE TABLE IF NOT EXISTS logging.delivery_jobs (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  job_id TEXT NOT NULL UNIQUE,
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  category TEXT NOT NULL,
  event_id TEXT NOT NULL,
  payload JSONB NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending',
  attempts INT NOT NULL DEFAULT 0,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  lease_owner TEXT NOT NULL DEFAULT '',
  lease_expires_at TIMESTAMPTZ,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_jobs_claim ON logging.delivery_jobs(state, next_attempt_at) WHERE state IN ('pending','retry');
CREATE INDEX IF NOT EXISTS idx_jobs_scope ON logging.delivery_jobs(organization_id, application_id, environment, state);

CREATE TABLE IF NOT EXISTS logging.dead_letters (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  job_id TEXT NOT NULL UNIQUE,
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  category TEXT NOT NULL,
  event_id TEXT NOT NULL,
  payload JSONB NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  attempts INT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  replayed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS logging.idempotency_keys (
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  category TEXT NOT NULL,
  event_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, application_id, environment, category, event_id)
);

CREATE TABLE IF NOT EXISTS logging.retention_policies (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL DEFAULT '*',
  environment TEXT NOT NULL DEFAULT '*',
  category TEXT NOT NULL,
  retention_days INT NOT NULL,
  archive_enabled BOOL NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS logging.legal_holds (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL DEFAULT '*',
  environment TEXT NOT NULL DEFAULT '*',
  resource_type TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  active BOOL NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS logging.export_jobs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  category TEXT NOT NULL,
  format TEXT NOT NULL DEFAULT 'jsonl',
  status TEXT NOT NULL DEFAULT 'pending',
  params JSONB NOT NULL DEFAULT '{}',
  result_path TEXT NOT NULL DEFAULT '',
  checksum TEXT NOT NULL DEFAULT '',
  row_count BIGINT NOT NULL DEFAULT 0,
  requested_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS logging.integrity_checkpoints (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  scope TEXT NOT NULL,
  category TEXT NOT NULL,
  last_event_id TEXT NOT NULL,
  last_hash TEXT NOT NULL,
  event_count BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (scope, category)
);

CREATE TABLE IF NOT EXISTS logging.archive_manifests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  category TEXT NOT NULL,
  object_key TEXT NOT NULL,
  checksum TEXT NOT NULL,
  row_count BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE IF EXISTS logging.archive_manifests;
DROP TABLE IF EXISTS logging.integrity_checkpoints;
DROP TABLE IF EXISTS logging.export_jobs;
DROP TABLE IF EXISTS logging.legal_holds;
DROP TABLE IF EXISTS logging.retention_policies;
DROP TABLE IF EXISTS logging.idempotency_keys;
DROP TABLE IF EXISTS logging.dead_letters;
DROP TABLE IF EXISTS logging.delivery_jobs;

