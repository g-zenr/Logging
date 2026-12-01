# Architecture diagrams (as-built)

## System context
```mermaid
flowchart TD
    SSO[Central SSO: Supabase Auth + authorize API]
    ERP[ERP] --> SDK[SDKs + OTel]
    HRIS[HRIS] --> SDK
    DMS[DMS and DAM] --> SDK
    AI[AI and n8n] --> SDK
    SSO --> SDK
    SSO --> GATEWAY[Go Authenticated Gateway :8081]
    SSO --> GRAFANA[Grafana :3101]
    SDK --> GATEWAY
    GATEWAY --> PG[(PostgreSQL logging schema)]
    PG --> WORKER[Outbox workers]
    WORKER --> ARCHIVE[(S3/S3Mock)]
    GATEWAY -->|OTLP /v1/logs + tenant| LOKI[(Loki native tenants)]
    GATEWAY -->|OTLP /v1/traces + tenant| TEMPO[(Tempo native tenants)]
    GATEWAY -->|OTLP /v1/metrics + tenant| MIMIR[(Mimir native tenants)]
    GATEWAY --> ALLOY[Alloy: infra logs + scrape only]
    ALLOY --> PROM[(Prometheus operator metrics)]
    LOKI --> GRAFANA
    TEMPO --> GRAFANA
    PROM --> GRAFANA
    MIMIR --> GRAFANA
    GATEWAY -->|/proxy/* tenant-enforced| GRAFANA
    GRAFANA --> ALERTS[Alertmanager]
```

## Auth + isolation
```mermaid
sequenceDiagram
    participant App
    participant GW as Gateway
    participant SSO
    participant DB
    App->>GW: Bearer access JWT + event (org/app/env claimed)
    GW->>GW: validate sig/iss/aud/exp/nbf/alg; reject ID tokens
    GW->>SSO: POST /api/v1/authorize (optional remote check)
    SSO-->>GW: allow/deny (default-deny)
    GW->>GW: enforce perm + org/app/env scope; strip X-Scope-OrgID
    GW->>DB: tx-local scope settings + insert + outbox (one tx)
```

## Durable outbox + recovery
```mermaid
flowchart LR
    TX[API tx: event + outbox row] --> Q[(delivery_jobs pending)]
    Q --> CLAIM[worker CLAIM ... FOR UPDATE SKIP LOCKED + lease]
    CLAIM --> OK[Complete: delete + archive critical]
    CLAIM --> FAIL[Fail: backoff+jitter retry]
    FAIL --> Q
    FAIL --> DLQ[(dead_letters after 10 tries)]
    DLQ --> REPLAY[authorized replay → pending]
```

## Telemetry tenancy
```mermaid
flowchart TD
    GW[Gateway injects X-Scope-OrgID=org|app|env] --> ALLOY
    ALLOY --> LOKI
    ALLOY --> TEMPO
    ALLOY --> MIMIR
```

## Database ER (core)
```mermaid
erDiagram
    applications ||--o{ services : has
    applications ||--o{ audit_events : scopes
    applications ||--o{ activity_events : scopes
    applications ||--o{ security_events : scopes
    applications ||--o{ business_events : scopes
    applications ||--o{ log_entries : scopes
    delivery_jobs ||--o{ dead_letters : escalates-to
    retention_policies ||--o{ legal_holds : constrained-by
    export_jobs }o--|| applications : scoped-to
    integrity_checkpoints }o--|| applications : anchors
```
