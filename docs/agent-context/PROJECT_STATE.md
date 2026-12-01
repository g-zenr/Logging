# Project state
Logging platform modular monolith (Go + Chi + pgx + goose), Supabase-compatible
Postgres, native multi-tenant telemetry. Gateway enforces SSO JWT + org/app/env
scope on every route; PostgreSQL is the durable ledger (7 migrations, RLS,
append-only audit, hash-chained checkpoints); Loki/Tempo/Mimir carry telemetry
behind authenticated gateway fanout with NATIVE per-scope tenants; Grafana uses
proxy data sources (OAuth wiring complete, interactive login operator-pending);
outbox worker delivers with DLQ/replay; exports are real files (redacted,
checksummed, expiring); retention is guarded + self-audited; alerts fire to a
local echo receiver (production webhook documented).
Current: all independently achievable work complete and live-verified on laptop
profiles; SSO positive-path + remote Supabase + Grafana login are operator-owned
external dependencies with exact unblock steps recorded.
