# Implementation status (source of truth)
States: NOT STARTED | IN PROGRESS | IMPLEMENTED | VERIFIED | BLOCKED | DEFERRED WITH JUSTIFICATION.
IMPLEMENTED != VERIFIED (VERIFIED needs reproducible evidence).

| Phase | Scope | State | Evidence |
|---|---|---|---|
| 0 Discovery | repo/env/SSO contracts | VERIFIED | SSO rev 27925af; live OIDC discovery + JWKS read (read-only) |
| 1 Truth audit + traceability | matrix vs §§4–83 | VERIFIED | docs/agent-context/TRACEABILITY.md |
| 2 Native Loki tenancy | gateway fanout, sanitized tenants, query proxy | VERIFIED | tenant_test (Loki): push/query + 6 negatives |
| 3 Tempo + Mimir tenancy | OTLP fanout (Tempo OTLP :4321, Mimir protobuf), proxies | VERIFIED | tenant_test (traces+metrics); Mimir JSON limitation documented |
| 4 Real SSO integration | live Supabase Auth JWKS interop | VERIFIED (negative paths) | tests/contract vs real ES256 key; EC-curve bug fixed; positive path BLOCKED (no user provisioning allowed) |
| 5 Grafana SSO + authorization | OAuth wiring, proxy datasources, anon off, break-glass | IMPLEMENTED | proxy_test (allowlist, scope, perms); interactive login BLOCKED (needs SSO user) |
| 6 Supabase remote | reachability probe | BLOCKED | DNS NXDOMAIN from here; no credentials; never attempted auth |
| 7 Export + retention | real files, checksum, expiry, redaction, legal holds, self-audit | VERIFIED | tests/export (redaction, cross-org denial, expiry path, guarded execute) |
| 8 Alerting | rules + local echo receiver, fire + resolve | VERIFIED | TestLoggingAPIDown fired, webhook delivered, resolved on recovery |
| 9 Reliability audit | crash/pause/outage/dup/saturation/SSO-down | VERIFIED | CHAOS_RESULTS.md + tests/chaos + flood numbers |
| 10 Onboarding acceptance | Go + Python apps, zero core changes | VERIFIED | examples + tests/onboarding (isolation + redaction) |
| 11 Backup/recovery/perf | pg_dump→restore; latency probes | VERIFIED | 494 rows + 18 checkpoints restored; p50 0.7ms query; 631 rps flood |
| 12 Security audit | bypass/leak/injection/privs/exposure/dep scans | VERIFIED | proxy allowlists; 127.0.0.1 binds; read-only api/worker; gitleaks clean; trivy 0 HIGH/CRITICAL; govulncheck clean (pre-otlp-proto; CI re-runs) |
| 13 Agentic docs | all context docs + diagrams + runbooks | VERIFIED | this set + TRACEABILITY + CHAOS_RESULTS |
| 14 Final acceptance + Git | report + commits + push | IN PROGRESS | FINAL_PRODUCTION_READINESS_REPORT.md next |

## Open defects
- store.Query cursor is limit-offset based (opaque cursor format TBD).
- Alloy OTel legs memory-bounded (documented); Loki single-tenant fanout replaced
  by gateway-native tenants — Alloy now infra/scrape only.
- Mimir JSON OTLP ingestion does not persist (protobuf verified; SDKs must send protobuf).
- Tempo flaps /status/* + /ready during ring bootstrap; data path verified healthy.

## External blockers
- SSO positive-path tokens + Grafana interactive login (need SSO-provisioned user/client — forbidden to self-provision).
- Remote Supabase (DNS NXDOMAIN; no credentials; no auth attempted).
- govulncheck re-run incl. otlp-proto (vuln DB fetch timed out locally; CI runs it).

## Next executable action
Final report → secret scan → commit → push.
