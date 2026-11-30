-- +goose Up
ALTER TABLE logging.log_entries ADD COLUMN IF NOT EXISTS integrity_hash TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE logging.log_entries DROP COLUMN IF EXISTS integrity_hash;
