# Dependency map (pinned)
Go (go.mod): chi v5.3.0, pgx v5.9.2, goose v3.24.3, jwt v5.2.2, uuid v1.6.0,
prometheus/client_golang v1.21.0, testify v1.10.0, otel v1.45.0 (+sdk/trace),
yaml v3.0.1, klauspost/compress v1.20.2 (via prometheus), x/text v0.41.0.
govulncheck (2026-12-01): 0 vulnerabilities affecting our code.
Toolchain via docker golang:1.27-alpine (WDAC workaround).
Containers: postgres:17 (digest-pinned, verified), grafana/loki:3.3.2,
grafana/tempo:2.7.2, prom/prometheus:v3.2.1, prom/alertmanager:v0.28.1,
grafana/alloy:v1.5.1, grafana/grafana:11.4.0, grafana/mimir:2.16.0,
adobe/s3mock:4.7.0, distroless static-debian12:nonroot.
Python SDK: httpx (user installs). TS SDK: typescript 5.6.3 (dev, typecheck OK).
No NATS/Kafka/Redis/K8s required.
