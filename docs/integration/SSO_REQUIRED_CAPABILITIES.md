# SSO required capabilities (Logging depends on these)

If SSO lacks an item, Logging continues with documented adapters + fixtures and
re-verifies later. Test fixtures are NEVER production-enabled.

1. JWKS/discovery URL for Supabase Auth-issued access tokens (issuer, audience,
   algorithms, rotation policy). Status: REQUIRED — derive from `SUPABASE_URL`
   (`/.well-known/jwks.json` pattern) and confirm with SSO agent.
2. Stable `Authorize` API availability for remote checks (`POST /api/v1/authorize`).
   Status: CONTRACT OBSERVED in `SSO/api/openapi.yaml`; live availability pending.
3. Canonical claim names for org/app/env/permissions (`orgs`, `apps`, `envs`,
   `permissions`, `azp`/`client_id`, `actor_type`). Status: PROPOSED — Logging
   accepts these; confirm exact SSO names before prod.
4. Service-account / client-credentials flow for machine ingestion.
   Status: REQUIRED — design exists (`PurposeService`); issuance flow pending.
5. Token introspection endpoint if opaque tokens are ever used. Status: NOT
   OBSERVED — JWT path implemented; opaque path documented only.
6. Application registration procedure (client_reference values for onboarding).
   Status: REQUIRED — document exact SSO admin steps when available.
7. Revocation/expiry windows (to set JWKS cache TTL + deny policy).
   Status: REQUIRED — default 10-min JWKS cache; tighten per SSO guidance.
8. SSO self-emission of auth events (login/logout/MFA/role changes) to Logging.
   Status: GUIDANCE — Logging provides SDK + outbox pattern; SSO owns emission.
