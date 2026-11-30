# Project state
Logging platform modular monolith (Go + Chi + pgx + goose), Supabase-compatible
Postgres, OTel native. API gateway enforces SSO JWT + org/app/env scope on every
route; PostgreSQL is the durable ledger (audit/activity/security/business +
operational log mirror); Loki/Tempo/Mimir carry high-volume telemetry behind the
authenticated gateway; Alloy batches/forwards with WAL; Grafana visualizes with
provisioned dashboards; outbox worker provides durable delivery with DLQ/replay.
Current: core code complete and unit/integration-tested on disposable Postgres;
compose profiles + observability configs written, live stack verification next.
