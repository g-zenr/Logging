-- +goose Up
ALTER TABLE logging.log_entries ADD COLUMN IF NOT EXISTS actor_id TEXT NOT NULL DEFAULT '';
ALTER TABLE logging.log_entries ADD COLUMN IF NOT EXISTS actor_type TEXT NOT NULL DEFAULT '';
ALTER TABLE logging.log_entries ADD COLUMN IF NOT EXISTS resource_type TEXT NOT NULL DEFAULT '';
ALTER TABLE logging.log_entries ADD COLUMN IF NOT EXISTS resource_id TEXT NOT NULL DEFAULT '';
ALTER TABLE logging.log_entries ADD COLUMN IF NOT EXISTS outcome TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE logging.log_entries DROP COLUMN IF EXISTS outcome;
ALTER TABLE logging.log_entries DROP COLUMN IF EXISTS resource_id;
ALTER TABLE logging.log_entries DROP COLUMN IF EXISTS resource_type;
ALTER TABLE logging.log_entries DROP COLUMN IF EXISTS actor_type;
ALTER TABLE logging.log_entries DROP COLUMN IF EXISTS actor_id;
