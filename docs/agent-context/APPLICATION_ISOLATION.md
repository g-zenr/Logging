# Application isolation (as-built)
Hierarchy: organization → application → environment → service → instance → event.
Tenant format for backends: `org-app-env` sanitized to [a-z0-9-] (Loki rejects `|`).
Enforcement points:
1. REST: JWT → claims(orgs/apps/envs/perms) → per-route perm + scope (`internal/authorization`); DEV creds cannot touch PROD (live-tested).
2. OTLP: same identity; tenant derived server-side, narrowed only by subset params; untrusted X-Scope-OrgID stripped (spoof test passes).
3. Loki/Tempo/Mimir: NATIVE per-tenant isolation (verified positive + negative per signal: erp/hris/dms-style splits, dev/prod, org001/org002).
4. Grafana: `/proxy/*` roots derive tenant from token; read-path allowlists; Explore cannot escape tenant (ad-hoc LogQL stays in tenant).
5. PG: RLS + tx-local scope; cross-org SELECT returns nothing (live-tested).
6. Exports/retention/integrity: scoped + legal-hold gated + self-audited.
Negative matrix (tests/isolation + tests/telemetry + tests/export): ERP↔HRIS,
DEV→PROD, cross-org, spoofed IDs/tenant-headers, Explore/direct-backend bypass
(direct backends localhost-bound + tenant-required), enumeration, admin scope-bypass.
