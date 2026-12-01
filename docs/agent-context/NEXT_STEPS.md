# Next steps (executable, operator-owned where marked)
1. [operator] Provision SSO test user + OAuth client; run Grafana interactive login; record evidence.
2. [operator] Provide Supabase DATABASE_URL (verify-full) + run migrate + remote smoke; record.
3. Push → review CI (backend/security/observability) results; pin Trivy SHA from log.
4. Re-run govulncheck locally once network allows (or accept CI result).
5. Opaque-cursor pagination; per-tenant `__tenant_id__` fanout follow-up (optional hardening).
6. Retention execution drills per policy window.
