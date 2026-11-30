# Runbooks (condensed, operator-ready)
## Setup/startup
See `docs/deployment/LOCAL_STARTUP.md`. Verify `/health/ready` + `migrate -command version`.
## Migrations
Review `migrations/*.sql`, backup note, then `go run ./cmd/migrate -command up`.
Remote Supabase only with explicit `DATABASE_MIGRATION_URL` + owner approval.
## SSO config
Set `SSO_ISSUER/SSO_JWKS_URL/SSO_AUDIENCE`; `SSO_REQUIRED=true` in prod.
Test with expired/tampered tokens (expect 401) and cross-app token (expect 403).
## Onboarding
`docs/integration/NEW_APPLICATION_ONBOARDING.md` + `admin validate-onboarding`.
## Secret/rotation
Rotate via secret manager, restart api/worker, confirm `/health/ready`; old JWTs
expire naturally; JWKS rotation is automatic (10m cache).
## Outage: API/worker/PG/Loki/Tempo/Mimir/Alloy down
Check `docker ps`, service logs, `/health/*`, `delivery/status`; DLQ via
`GET /v1/delivery/dead-letters` + replay after root-cause fix.
## Queue backlog
`delivery/status` oldest timestamp; scale workers; per-app caps in worker drain;
alert `DeliveryQueueBacklog` fires >1000.
## Integrity verification
`POST /v1/audit/integrity/verify` per scope; mismatch → freeze retention,
export evidence, escalate (see THREAT_MODEL for superuser caveat).
## Resource exhaustion/disk
Alloy WAL + Loki/Tempo/Mimir volumes bounded in compose; prune only
Logging-named volumes; add retention tightening before destructive runs.
## Backup/restore
PG: `pg_dump` of `logging` schema; object storage versioning; Grafana = git
provisioning. Restore to disposable env first; verify integrity checkpoints.
## Incident investigation
Correlate: audit row → correlation_id/trace_id → Loki query + Tempo trace via
Grafana links; scope every step by org/app/env.
## Upgrade/rollback
Pin versions (DEPENDENCY_MAP); migrate up is forward-only; rollback = previous
image + `goose down` only if migration marked reversible; verify version endpoint.
