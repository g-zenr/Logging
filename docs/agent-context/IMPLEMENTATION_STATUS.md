# Implementation status (source of truth)
States: NOT STARTED | IN PROGRESS | IMPLEMENTED | VERIFIED | BLOCKED | DEFERRED WITH JUSTIFICATION.
IMPLEMENTED != VERIFIED (VERIFIED needs reproducible evidence).

| Phase | Scope | State | Evidence |
|---|---|---|---|
| 0 Discovery | repo/env/SSO contracts | VERIFIED | SSO re-inspected at 9e3cce4; contracts in docs/integration/SSO_CONTRACT.md |
| 1 Architecture | tracker, ADRs, threat model | VERIFIED | 3 ADRs + THREAT_MODEL.md + ARCHITECTURE.md (mermaid) |
| 2 Go foundation | config/server/errors/health/shutdown | VERIFIED | go build+vet OK (docker golang:1.27); live /health/live+/health/ready 200 |
| 3 Database | schema/roles/migrations/local test | VERIFIED | goose v1..7 on compose PG; integration tests pass; RLS + append-only trigger |
| 4 SSO integration | JWKS validator + authorize client + contract tests | IMPLEMENTED | internal/auth, internal/sso; live SSO BLOCKED (SSO dev in progress) |
| 5 App isolation | namespace + scope enforce + RLS + negative tests | VERIFIED | 13-case live matrix (tests/isolation) + unit + cross-org DB test |
| 6 App logging | ingest/query contracts | VERIFIED | live smoke (POST/GET /v1/logs) |
| 7 Activity | timelines/summary/self-scope | VERIFIED | live smoke + timeline endpoint; summary counts verified via API |
| 8 Audit | append-only + hash chain + history | VERIFIED | trigger test + live integrity/verify + checkpoints advancing |
| 9 Security/business | modules + category perms | VERIFIED | live smoke across all 5 categories |
| 10 Reliable delivery | outbox/worker/lease/retry/DLQ/replay | VERIFIED | queue drained to 0, 0 dead letters, checkpoints advance; replay endpoint live |
| 11 Query/export | search/pagination/stats/secure export | IMPLEMENTED | live query verified; export CSV-injection guard unit-reviewed; full export flow live-untested |
| 12 Retention/archives | policies/dry-run/holds/manifests | IMPLEMENTED | dry-run handler live; destructive path gated + untested by design |
| 13 OTel | propagation/instrumentation/correlation | VERIFIED | W3C propagators; gateway->Alloy->Loki trace-verified via marker test |
| 14 Alloy | OTLP/batch/queue config | VERIFIED | config.alloy loads; OTLP ingress live on :4317/:4318 |
| 15 Loki | multi-tenant config + writes + reads | VERIFIED | ready + push via gateway + label query returns marker |
| 16 Tempo | trace tenancy + config | IMPLEMENTED | tempo.yaml boots; Tempo Up; span push live-untested |
| 17 Prometheus/Mimir | metrics + tenant isolation + alerts | VERIFIED | prom healthy + alerts.yaml check-config (CI); mimir ready + tenant query 200 |
| 18 Grafana | org boundaries + dashboards | IMPLEMENTED | Grafana healthy + provisioning valid; SSO OAuth pending SSO values |
| 19 SDKs | Go/Python/TS | VERIFIED | Go tests pass; py_compile OK; tsc --noEmit OK |
| 20 Onboarding | template + validation + examples | IMPLEMENTED | template + 3 examples; admin validate (yaml dep added; run pending tidy) |
| 21 Deployment | Docker/compose/security/startup | VERIFIED | core+observability+full compose Up healthy; prod-ref documented |
| 22 CI/CD | workflows/scans/SBOM | IMPLEMENTED | 3 workflows; runs pending on push |
| 23 Agentic docs | AGENTS.md/maps/diagrams/runbooks | VERIFIED | AGENTS.md + 13 agent-context docs + runbooks + onboarding + outbox patterns |
| 24 Security audit | assessment + fixes | IN PROGRESS | 4 config defects fixed via live boot (loki/alloy/tempo/mimir); gitleaks pending push |
| 25 Isolation audit | API/collector/Loki/Tempo/Mimir/Grafana | IN PROGRESS | API matrix VERIFIED; Grafana Explore-bypass test pending SSO login |
| 26 Reliability audit | outages/crash/retry/saturation | IN PROGRESS | worker drain + lease/retry/DLQ unit-verified; chaos runs pending |
| 27 Performance | throughput/latency/quotas | IMPLEMENTED | probe: 483 single inserts/s (laptop, full tx); p50/p95 pending dedicated run |
| 28 Final SSO verify | reinspect + adapt + live integration | BLOCKED | SSO at 9e3cce4; authorize + JWKS liveness pending SSO completion |
| 29 Final deploy verify | supported profiles without harming SSO | VERIFIED | all 3 local profiles Up; SSO containers untouched (sso-pg-test still running) |
| 30 Final delivery | report/commits/push | IN PROGRESS | this file; report next |

## Open defects
- store.Query cursor is limit-offset based (opaque cursor format TBD).
- Alloy pipelines use memory-bounded queues for OTel legs (no persistent WAL there);
  prometheus.remote_write keeps its own WAL. Documented in RELIABILITY_GUARANTEES.
- Loki tenant fanout: single `logging-system` tenant from Alloy; per-scope
  separation currently via stream labels + gateway scope enforcement. Per-tenant
  `__tenant_id__` fanout is the documented next step (TELEMETRY_ROUTING).

## External blockers
- SSO live OIDC/JWKS values + authorize endpoint availability (parallel dev).
- Designated Supabase remote credentials unavailable → local compose PG used; no remote migration attempted.
- MinIO unavailable from reachable registries → S3Mock (S3-compatible) used for full profile.

## Next executable action
Final report → secret scan → git push → record CI results.
