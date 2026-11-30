# Telemetry routing
App → (Bearer OTLP) → Logging gateway `/otlp/*` (auth + scope, strip+inject
`X-Scope-OrgID: org|app|env`, never forwards the bearer token) → Alloy
(batch, memory-bounded queues) → Loki (auth_enabled, per-tenant overrides),
Tempo (multitenancy), Mimir/Prometheus (remote-write).
Current fanout: Alloy lands telemetry in the `logging-system` tenant with
per-scope stream labels; gateway scope enforcement is the authorization
boundary (verified by marker test + spoof-header rejection). Next step:
per-tenant `__tenant_id__` fanout or per-scope Alloy endpoints for hard Loki
tenant separation — then re-run the isolation matrix against Loki/Tempo/Mimir
direct query paths.
Grafana data sources proxy with server-side tenant headers.
Low-cardinality discipline: no user/event/request/trace IDs as index labels.
Trace correlation: W3C traceparent → trace_id in PG rows + Loki derived field →
Tempo link. Backend ports are host-bound for laptop dev only; production
reference exposes only the gateway + Grafana.
