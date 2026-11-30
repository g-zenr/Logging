# System map
- Entry: `cmd/api` (:8081) → `internal/httpapi` (auth mw, scope enforce, rates).
- Identity: `internal/auth` (JWKS/test fixture), `internal/sso` (authorize client).
- Policy: `internal/authorization` (perm + org/app/env), `internal/namespace`.
- Domain: `internal/events` (envelope), `internal/store` (persistence),
  `internal/delivery` + `internal/worker` (outbox), `internal/integrity`,
  `internal/retention` (policies via handlers), `internal/quotas`, `internal/redaction`.
- Telemetry: `internal/telemetry` (W3C), Alloy → Loki/Tempo/Mimir/Prometheus.
- UI/alerts: Grafana (provisioned), Alertmanager + Prometheus rules.
- Ports (host): API 8081, PG 55433, Grafana 3101, Loki 3210, Tempo 3320,
  Prom 3330, Mimir 3340, Alloy 3350, MinIO 3360/3361. SSO keeps 8080/55432.
