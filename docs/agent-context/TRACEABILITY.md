# Requirement traceability matrix (master prompt §§4–83 → implementation → test → status)

| Req | Requirement | Implementation | Test / evidence | Status |
|---|---|---|---|---|
| §4 | Chi + pgx + goose + OTel + Alloy/Loki/Tempo/Prom/Mimir + outbox + S3 | go.mod; deployments/* | build+vet OK; compose Up | VERIFIED |
| §5 | Modular monolith, separate API/worker | cmd/api, cmd/worker, internal/* | live processes | VERIFIED |
| §6 | Architecture diagram | docs/architecture/ARCHITECTURE.md | matches code | VERIFIED |
| §7 | 4 deployment profiles | deployments/compose/*.yml | all Up | VERIFIED |
| §8-9 | SSO sole authority; contract discovery | internal/auth, internal/sso; docs/integration/SSO_CONTRACT.md (rev 27925af) | tests/contract live JWKS | VERIFIED (negative paths) |
| §10 | Token validation (sig/iss/aud/exp/nbf/alg/JWKS/rotation/ID-reject) | internal/auth/jwks.go | auth_test + jwks_ec_test + live contract | VERIFIED |
| §11 | Permission model logging:* | internal/auth perms | enforcement tests | VERIFIED |
| §12 | SSO incomplete → adapters + fixtures + docs | TestFixture (non-prod guard), SSO_REQUIRED_CAPABILITIES.md | startup guard | VERIFIED |
| §13 | No circular SSO dependency (outbox, backoff, breaker, idempotency) | docs/integration/OUTBOX_PATTERNS.md; sso client deny-closed + timeout | sso_test | VERIFIED |
| §14-15 | org/app/env hierarchy + scope enforcement | internal/namespace, authorization | isolation matrix (13 live) | VERIFIED |
| §16 | PG RLS, least-privilege, tx-local scope | migrations/0004, storage.WithScope | integration cross-org | VERIFIED |
| §17 | Loki/Tempo/Mimir tenancy, gateway injects tenant | proxy fanout + tenantScope; native X-Scope-OrgID | tenant_test (3 signals) | VERIFIED |
| §18 | Prometheus isolation; Mimir multi-tenant | Mimir full profile; prom operator-only | mimir tenant query | VERIFIED |
| §19 | Grafana SSO/roles/scoped datasources | provisioning + proxy roots + OAuth wiring | proxy_test; login BLOCKED (no user) | IMPLEMENTED |
| §20-21 | Supabase config; schema ownership, roles | .env.example; migrations; roles | local PG; remote BLOCKED (DNS fail, no creds) | BLOCKED (external) |
| §22 | Storage responsibilities (PG ledger, Loki logs, Tempo traces, S3 archive) | store.go; alloy; archive_manifests | live push/query | VERIFIED |
| §23 | Schema: namespaces/events/outbox/retention/legal/export/integrity | migrations 0001-0007 | goose v7; integration | VERIFIED |
| §24 | Canonical envelope v1.0 + server fields + UTC | internal/events | events_test | VERIFIED |
| §25-33 | Log/activity/audit/auth/security/business/API/infra/AI events | 5 tables + handlers + middleware pattern | live smoke all categories | VERIFIED |
| §34-35 | Critical/standard/telemetry classes; durable ingestion | outbox insert in tx; quotas; 207 partial | integration + flood | VERIFIED |
| §36 | Outbox: claim/lease/retry/DLQ/replay/fairness | internal/delivery + worker | integration + crash test | VERIFIED |
| §37 | Integrity hash chain + checkpoints + verify API | internal/integrity; verify endpoint | hash test; live verify | VERIFIED |
| §38 | Self-audit (retention/replay/exports) | retention self-audit row; replay audit note | retention test | VERIFIED |
| §39 | Failure recovery | CHAOS_RESULTS.md | crash/pause/outage tests | VERIFIED (bounded) |
| §40-41 | Alloy OTLP/batch/queues; Loki tenancy/retention/limits | config.alloy; loki.yaml+overrides | Alloy up; live push/query | VERIFIED |
| §42-43 | Tempo traces; Prometheus+Mimir metrics + alerts | tempo.yaml; prometheus+mimir+alerts | trace/metric tenant tests | VERIFIED |
| §44-45 | Dashboards; log↔trace↔audit correlation | 2 dashboards; trace_id everywhere | marker tests | VERIFIED |
| §46 | Alerting (representative rules + webhook) | alerts.yaml + echo receiver | live fire + resolve | VERIFIED |
| §47-49 | REST API + OpenAPI + search/pagination | handlers + api/openapi.yaml; cursor paging | smoke + isolation | VERIFIED |
| §50-52 | Go/Python/TS SDKs; examples; onboarding template | sdk/*; examples/*; onboarding-template | sdk tests; onboarding acceptance | VERIFIED |
| §53 | Redaction (recursive, pre-persist/export) | internal/redaction | unit + export leak test | VERIFIED |
| §54-55 | Retention policies/dry-run/legal holds/archives; exports | retention_execute + exports with files | export+retention tests | VERIFIED |
| §56 | Noisy-neighbor quotas | quotas limiter (ingest + OTLP) | flood: 429 shed, 0 loss | VERIFIED |
| §57-59 | Repo structure; AGENTS.md; agent-context | as specified | present | VERIFIED |
| §60-61 | Arch diagrams; runbooks | ARCHITECTURE.md; RUNBOOKS.md + CHAOS_RESULTS.md | present | VERIFIED |
| §62-66 | Env discovery; Docker security; compose commands; CI; supply chain | read-only images; 127.0.0.1 binds; 3 workflows; SBOM; govulncheck clean (pre-otlp-proto) | CI on push | IMPLEMENTED |
| §67-74 | Unit/integration/isolation/auth/integrity/reliability/e2e/perf tests | tests/* | all pass (see VERIFICATION_STATUS) | VERIFIED |
| §75 | Backup/recovery | pg_dump→restore verified | 494 rows + 18 checkpoints | VERIFIED |
| §76-77 | Phases; IMPLEMENTATION_STATUS tracker | docs/agent-context | present | VERIFIED |
| §78-79 | Git delivery; no secrets; no SSO modification | 5 commits + new; gitleaks clean | push pending | IN PROGRESS |
| §80-83 | Verification gate; final report; definition of done; start | this matrix + FINAL_PRODUCTION_READINESS_REPORT.md | — | IN PROGRESS |

## Remaining gaps (honest)
- Grafana interactive SSO login (needs SSO-provisioned user; wiring complete).
- Remote Supabase (DNS NXDOMAIN from here; no credentials).
- SSO positive-path tokens (would require creating users in SSO Auth — forbidden).
- JSON OTLP metrics ingestion by Mimir (protobuf verified; SDKs documented).
- Destructive retention on remote (by design, local-only verified).
- govulncheck re-run incl. otlp-proto (vuln DB fetch timed out locally; CI runs it).
