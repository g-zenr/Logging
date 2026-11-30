-- +goose Up
CREATE TABLE IF NOT EXISTS logging.audit_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id TEXT NOT NULL,
  schema_version TEXT NOT NULL DEFAULT '1.0',
  occurred_at TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  instance TEXT NOT NULL DEFAULT '',
  deployment_id TEXT NOT NULL DEFAULT '',
  producer_id TEXT NOT NULL DEFAULT '',
  verified_producer TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'INFO',
  event_type TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  actor_id TEXT NOT NULL DEFAULT '',
  actor_type TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  correlation_id TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  trace_id TEXT NOT NULL DEFAULT '',
  span_id TEXT NOT NULL DEFAULT '',
  attributes JSONB NOT NULL DEFAULT '{}',
  prev_values JSONB,
  new_values JSONB,
  integrity_hash TEXT NOT NULL DEFAULT '',
  UNIQUE (organization_id, application_id, environment, event_id)
);
CREATE INDEX IF NOT EXISTS idx_audit_scope_time ON logging.audit_events(organization_id, application_id, environment, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_resource ON logging.audit_events(organization_id, application_id, environment, resource_type, resource_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_correlation ON logging.audit_events(correlation_id) WHERE correlation_id <> '';
CREATE INDEX IF NOT EXISTS idx_audit_trace ON logging.audit_events(trace_id) WHERE trace_id <> '';

CREATE TABLE IF NOT EXISTS logging.activity_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id TEXT NOT NULL,
  schema_version TEXT NOT NULL DEFAULT '1.0',
  occurred_at TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  instance TEXT NOT NULL DEFAULT '',
  verified_producer TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'INFO',
  event_type TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  actor_id TEXT NOT NULL DEFAULT '',
  actor_type TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  correlation_id TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  trace_id TEXT NOT NULL DEFAULT '',
  span_id TEXT NOT NULL DEFAULT '',
  attributes JSONB NOT NULL DEFAULT '{}',
  UNIQUE (organization_id, application_id, environment, event_id)
);
CREATE INDEX IF NOT EXISTS idx_activity_scope_time ON logging.activity_events(organization_id, application_id, environment, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_activity_actor ON logging.activity_events(organization_id, application_id, actor_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS logging.security_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id TEXT NOT NULL,
  schema_version TEXT NOT NULL DEFAULT '1.0',
  occurred_at TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  instance TEXT NOT NULL DEFAULT '',
  verified_producer TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'WARN',
  event_type TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  actor_id TEXT NOT NULL DEFAULT '',
  actor_type TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  correlation_id TEXT NOT NULL DEFAULT '',
  trace_id TEXT NOT NULL DEFAULT '',
  span_id TEXT NOT NULL DEFAULT '',
  attributes JSONB NOT NULL DEFAULT '{}',
  UNIQUE (organization_id, application_id, environment, event_id)
);
CREATE INDEX IF NOT EXISTS idx_security_scope_time ON logging.security_events(organization_id, application_id, environment, occurred_at DESC);

CREATE TABLE IF NOT EXISTS logging.business_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id TEXT NOT NULL,
  schema_version TEXT NOT NULL DEFAULT '1.0',
  occurred_at TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  instance TEXT NOT NULL DEFAULT '',
  verified_producer TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'INFO',
  event_type TEXT NOT NULL,
  message TEXT NOT NULL DEFAULT '',
  actor_id TEXT NOT NULL DEFAULT '',
  actor_type TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT '',
  correlation_id TEXT NOT NULL DEFAULT '',
  trace_id TEXT NOT NULL DEFAULT '',
  span_id TEXT NOT NULL DEFAULT '',
  attributes JSONB NOT NULL DEFAULT '{}',
  UNIQUE (organization_id, application_id, environment, event_id)
);
CREATE INDEX IF NOT EXISTS idx_business_scope_time ON logging.business_events(organization_id, application_id, environment, occurred_at DESC);

CREATE TABLE IF NOT EXISTS logging.log_entries (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_id TEXT NOT NULL,
  schema_version TEXT NOT NULL DEFAULT '1.0',
  occurred_at TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  organization_id TEXT NOT NULL,
  application_id TEXT NOT NULL,
  environment TEXT NOT NULL,
  service TEXT NOT NULL DEFAULT '',
  instance TEXT NOT NULL DEFAULT '',
  deployment_id TEXT NOT NULL DEFAULT '',
  verified_producer TEXT NOT NULL DEFAULT '',
  severity TEXT NOT NULL DEFAULT 'INFO',
  event_type TEXT NOT NULL DEFAULT 'log.message',
  message TEXT NOT NULL DEFAULT '',
  correlation_id TEXT NOT NULL DEFAULT '',
  request_id TEXT NOT NULL DEFAULT '',
  trace_id TEXT NOT NULL DEFAULT '',
  span_id TEXT NOT NULL DEFAULT '',
  attributes JSONB NOT NULL DEFAULT '{}',
  UNIQUE (organization_id, application_id, environment, event_id)
);
CREATE INDEX IF NOT EXISTS idx_logs_scope_time ON logging.log_entries(organization_id, application_id, environment, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_severity ON logging.log_entries(organization_id, application_id, environment, severity, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_trace ON logging.log_entries(trace_id) WHERE trace_id <> '';

-- +goose Down
DROP TABLE IF EXISTS logging.log_entries;
DROP TABLE IF EXISTS logging.business_events;
DROP TABLE IF EXISTS logging.security_events;
DROP TABLE IF EXISTS logging.activity_events;
DROP TABLE IF EXISTS logging.audit_events;

