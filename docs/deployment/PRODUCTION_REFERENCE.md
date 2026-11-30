# Production reference
TLS via reverse proxy (never expose Loki/Tempo/Mimir raw). External Postgres =
Supabase with `sslmode=verify-full` + `DATABASE_SSL_ROOT_CERT`; runtime uses
least-privilege role from migrations (never postgres superuser). Secrets from a
manager (env injection), never committed. Replicas: api x3, worker x2 minimum;
HA Loki/Tempo/Mimir per vendor docs; backups: PG PITR + object-storage
versioning + Grafana provisioning in git; RPO/RTO set by operator policy.
Destructive retention requires explicit `RETENTION_DESTRUCTIVE_ENABLED=true`
plus legal-hold clearance; default off.
