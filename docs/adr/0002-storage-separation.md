# ADR 0002 — PostgreSQL as durable ledger, Loki for high-volume logs
Date: 2026-12-01. Status: accepted.
Context: audit must be queryable, append-only, integrity-checked; debug logs are voluminous.
Decision: PG authoritative for audit/activity/security/business + operational-log
mirror; Loki for high-volume log storage/search; Tempo traces; Mimir/Prom metrics;
S3 for archives. Loki is never the compliance ledger.
