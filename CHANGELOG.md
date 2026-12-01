# Changelog
## 0.2.0 — 2026-12-02
- Gateway-native multi-tenant telemetry (Loki/Tempo/Mimir OTLP fanout, query + Grafana proxy roots).
- Real export files (redacted, checksummed, expiring); guarded retention execution with legal holds + self-audit.
- Alert firing + recovery verified via local echo receiver; chaos matrix with measured results.
- Live SSO JWKS interop vs local Supabase Auth (fixed EC-curve bug); two-language onboarding acceptance.
- Backup/restore verified; perf probes; Trivy 0 HIGH/CRITICAL.
## 0.1.0 — 2026-12-01
- Initial platform: gateway, five event categories, outbox worker, integrity,
  retention/export/delivery APIs, OTel routing configs, 3 SDKs, 4 compose
  profiles, CI, docs. Verified on disposable Postgres; SSO live + remote
  Supabase pending.
