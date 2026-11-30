# Local startup
## Core (API + worker + Postgres)
```powershell
Copy-Item .env.example .env.local
docker compose -p logging -f deployments/compose/docker-compose.core.yml up -d postgres
# migrations run automatically via the migrate service; or manually:
# docker run ... go run ./cmd/migrate -command up
docker compose -p logging -f deployments/compose/docker-compose.core.yml up -d
curl http://localhost:8081/health/live
curl http://localhost:8081/health/ready
```
## Observability / Full
```powershell
docker compose -p logging -f deployments/compose/docker-compose.core.yml -f deployments/compose/docker-compose.observability.yml up -d
docker compose -p logging -f deployments/compose/docker-compose.core.yml -f deployments/compose/docker-compose.observability.yml -f deployments/compose/docker-compose.full.yml up -d
```
Grafana: http://localhost:3101. Never run `docker prune`/volume rm (shared laptop).
Stop only Logging services: `docker compose -p logging ... stop` (never touch SSO containers).
