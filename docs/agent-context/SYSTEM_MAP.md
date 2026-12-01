# System map
- Entry: `cmd/api` (:8081) → `internal/httpapi` (auth mw, scope enforce, rates).
- Identity: `internal/auth` (JWKS/test fixture), `internal/sso` (authorize client, deny-closed).
- Policy: `internal/authorization` (perm + org/app/env), `internal/namespace` (tenant IDs).
- Domain: `internal/events` (envelope), `internal/store` (persistence),
  `internal/delivery` + `internal/worker` (outbox), `internal/integrity`,
  retention/export (handlers), `internal/quotas`, `internal/redaction`.
- Telemetry: gateway-native fanout (Loki/Tempo/Mimir OTLP + per-scope tenants),
  read/query proxies + Grafana `/proxy/*` roots; Alloy = infra logs + scrape.
- UI/alerts: Grafana (provisioned proxy datasources, anon off), Alertmanager + echo receiver + Prometheus rules.
- Ports (host, localhost-bound): API 8081, PG 55433, Grafana 3101, Loki 3210, Tempo 3320 (+OTLP 4320/4321), Prom 3330, Mimir 3340, Alloy 3350, S3Mock 3360, echo 3363. SSO keeps 8080/5432x.
