# Telemetry routing (as-built 2026-12-02)
App → (Bearer OTLP) → Logging gateway `/otlp/*` (auth + perms + OTLP quotas,
strip+inject `X-Scope-OrgID: org-app-env` (sanitized [a-z0-9-]; Loki rejects
`|`), bearer never forwarded):
- `/otlp/v1/logs` → Loki OTLP (`LOKI_URL/otlp/v1/logs`), native tenant.
- `/otlp/v1/traces` → Tempo OTLP (`TEMPO_OTLP_URL/v1/traces`, container :4318), native tenant.
- `/otlp/v1/metrics` → Mimir OTLP (protobuf only; JSON accepted-but-dropped by Mimir).
Unknown signals → 404. Backend down → 502 (PG REST path unaffected).
Reads (all token-scoped, tenant-enforced):
- `/v1/telemetry/loki/query|tempo/traces/{id}|mimir/query` (explicit org/app/env, JSON clients).
- `/proxy/{loki,tempo,mimir}/*` (Grafana-facing, scope from token + subset override, read-path allowlists, admin/mutation paths denied).
Alloy: infra/container logs + Prometheus scraping only (no longer in app path).
Grafana datasources point at `/proxy/*` with OAuth token forwarding; anonymous off.
Low-cardinality discipline kept; W3C traceparent propagated as span attribute;
trace_id recorded on PG rows for log↔trace correlation.
Backend ports localhost-bound (laptop dev); prod reference exposes gateway + Grafana only.
