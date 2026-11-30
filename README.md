# Logging — Centralized Logging, Audit, Activity & Observability Platform

Central ecosystem service for application logs, audit, activity, security and
business events, plus authenticated telemetry routing (Loki/Tempo/Mimir).

## Start here
1. `AGENTS.md` — agent rules, security invariants, commands.
2. `docs/agent-context/README.md` — context index.
3. `docs/agent-context/PROJECT_STATE.md` — current state.
4. `docs/integration/SSO_CONTRACT.md` — verified SSO contracts.
5. `docs/integration/NEW_APPLICATION_ONBOARDING.md` — onboard an app.

## Quickstart (Core profile, disposable local Postgres)
```powershell
Copy-Item .env.example .env.local
docker compose -p logging -f deployments/compose/docker-compose.core.yml up -d postgres
$env:DATABASE_URL="postgres://logging:logging@localhost:55433/logging?sslmode=disable"
$env:DATABASE_MIGRATION_URL="postgres://logging_migrator:logging_migrator@localhost:55433/logging?sslmode=disable"
go run ./cmd/migrate -command up
go run ./cmd/api
```

## Profiles
- Core: API + worker + PostgreSQL + migrations.
- Observability: + Alloy, Loki, Tempo, Prometheus, Alertmanager, Grafana.
- Full: + Mimir + MinIO (S3-compatible) + tenant-isolated telemetry routing.
- Production reference: `deployments/compose/docker-compose.prod-ref.yml` (TLS, secrets, HA notes).

See `docs/deployment/LOCAL_STARTUP.md` and `docs/runbooks/*`.
