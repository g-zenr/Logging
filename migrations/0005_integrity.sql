-- +goose Up
ALTER TABLE logging.activity_events ADD COLUMN IF NOT EXISTS integrity_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE logging.security_events ADD COLUMN IF NOT EXISTS integrity_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE logging.business_events ADD COLUMN IF NOT EXISTS integrity_hash TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE logging.activity_events DROP COLUMN IF EXISTS integrity_hash;
ALTER TABLE logging.security_events DROP COLUMN IF EXISTS integrity_hash;
ALTER TABLE logging.business_events DROP COLUMN IF EXISTS integrity_hash;
