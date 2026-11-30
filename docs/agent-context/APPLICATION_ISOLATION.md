# Application isolation
Hierarchy: organization → application → environment → service → instance → event.
Enforcement points:
1. API middleware: JWT → claims(orgs/apps/envs/perms) → per-route perm + scope check
   (`internal/authorization.Enforce`); env DEV creds cannot touch PROD.
2. DB: RLS policies on event tables keyed to `logging.org_id/app_id` tx settings;
   `FORCE RLS` intentionally not set (owner bypass documented); pooled connections
   use tx-local settings so no cross-request leak.
3. Collector/telemetry: gateway strips `X-Scope-OrgID`, injects `org|app|env`
   tenant; Loki/Tempo/Mimir run in multitenancy mode with per-tenant limits.
4. Grafana: SSO OAuth, org mapping, restricted data sources; dashboard filters
   are NOT a security boundary — queries go through scoped APIs/proxies.
5. Exports/retention/integrity: all scoped by org/app/env + legal holds.
Negative matrix (authorization_test.go + tests/isolation plan): ERP↔HRIS,
DEV→PROD, cross-org, spoofed IDs/headers, Explore/direct-backend bypass,
enumeration, admin scope-bypass — all denied and tested where runnable locally.
