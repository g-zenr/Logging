# Security invariants (mirror AGENTS.md; details in docs/security/THREAT_MODEL.md)
1. Fail closed everywhere; no anonymous fallback in production.
2. SSO/Supabase Auth sole identity; reject ID tokens; alg allowlist; key rotation.
3. Scope (org/app/env) from verified identity only; strip X-Scope-OrgID.
4. RLS + app enforcement + trigger append-only for audit.
5. Least-privilege DB roles; migrations only.
6. Redact before persist/forward/export; never log secrets.
7. Test fixtures never in production (startup guard).
8. No secrets in repo/logs/dashboards; gitleaks scanned.
9. Exports scoped, expiring, no public URLs, CSV-injection guarded.
10. Alerts carry no sensitive payloads.
