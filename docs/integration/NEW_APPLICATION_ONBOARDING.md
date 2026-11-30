# New application onboarding (for humans and AI agents)

Goal: onboard `example-app` without changing Logging source code.

## 1. Register with SSO (identity authority)
1. Create application record + environments (dev/staging/prod) in SSO.
2. Create service account / OAuth client for server-to-server ingestion.
3. Grant Logging permissions needed, e.g.:
   `logging:logs:write logging:audit:write logging:audit:read logging:telemetry:write`.
4. Note: `resource_audience`, `client_reference`, claim names from SSO admin.

## 2. Fill the onboarding template
Copy `deployments/onboarding-template.yaml`, set `application.id` (immutable,
lowercase), environments, SSO references, retention needs.

Validate offline:
```powershell
go run ./cmd/admin -command validate-onboarding -file deployments/onboarding-template.yaml
```

## 3. Seed namespace rows (operator)
```sql
INSERT INTO logging.applications(id, organization_id, display_name, environments)
VALUES ('example-app','org001','Example',['development','staging','production']);
INSERT INTO logging.services(id, application_id, organization_id, environment)
VALUES ('api','example-app','org001','production');
```

## 4. Integrate the app (pick an SDK)
- Go: `sdk/go/logging` — `client.Info/Audit/Activity/Security/Business`.
- Python: `sdk/python/logging_client.py` (+ FastAPI middleware in `examples/fastapi`).
- Node: `sdk/typescript/src/client.ts`.
- Others: OpenAPI `api/openapi.yaml` + OTel SDK pointing at `/otlp` with Bearer token.
- Emit stable `event_id` (UUID) for idempotent retries; use transactional outbox
  for business events (commit business row + outbox row atomically; see `docs/integration/OUTBOX_PATTERNS.md`).

## 5. Verify
1. `POST /v1/logs` with the service token → 202.
2. `GET /v1/logs?organization_id=..&application_id=..` with reader token → row visible.
3. Negative: token for another app querying this app → 403.
4. Traces: propagate W3C `traceparent`; check Tempo + Grafana link.
5. Dashboards: filter by `tenant="org|app|env"`; confirm no cross-tenant data.

## Rules
- Never trust client-supplied org/app/env — gateway derives scope from the token.
- Never send tokens/passwords in events — redaction is backstop, not permission.
- Debug logs are sampled; audit/security/business are never sampled.
