# SSO contract (verified 2026-12-01; re-inspected at SSO rev 27925af)

Source: read-only sibling `../SSO`. Do NOT modify.
Local Supabase stack observed running (supabase_*_SSO containers); only
PUBLIC, unauthenticated metadata was read (OIDC discovery + JWKS). No SSO
state, secret, or user was created, modified, or read.

## Identity authority
- Supabase Auth is the credential authority (SSO `docs/knowledge/SECURITY_INVARIANTS.md` #4, `internal/identity/supabase.go`).
- No local passwords in Logging. No independent JWT issuance.

## Token validation (mirrors SSO `internal/authentication/oidc/validate.go`)
- Purpose separation: `id_token` vs `access_token` vs `service_credential`.
- ID tokens MUST be rejected as business API credentials (AUTH-006).
- Access tokens: issuer match (AUTH-004), expiry (AUTH-003), client binding via
  `azp`/`client_id` (AUTH-005), MFA/AMR where required (AUTH-008).
- Algorithm allowlist enforced at verification; `none` forbidden.
- Audience alone insufficient — client binding required.
- Logging implementation: `internal/auth/jwks.go` (JWKS, rotation, fail-closed).

## Authorization API (verified: `SSO/api/openapi.yaml`, unchanged at 27925af)
- `POST /api/v1/authorize` Bearer JWT
- Request: `{tenant_id, subject_id, action, resource, resource_id?, attributes?, relationships?, application?, mfa?, step_up_fresh?}`
- Response: `{decision_id, effect: allow|deny, reason_codes, obligations?, policy_version}`
- Default-deny: invalid input never yields an allow.
- Logging uses it as fallback/remote check (`internal/sso/client.go`); absence or error → deny (unit-tested).

## Registry APIs (contract observed, liveness pending)
- `POST/GET /api/v1/tenants`, `GET /api/v1/tenants/{id}` (members only).
- `POST /api/v1/applications` (`application.create`), `GET /api/v1/applications`,
  `GET/PATCH /api/v1/applications/{id}`, `POST .../suspend` — use for Logging
  onboarding client references instead of inventing a registry.
- `GET /api/v1/permissions` catalog — future home for the `logging:*` names.
- `POST /api/v1/roles`, `POST /api/v1/roles/{id}/assign`, `POST/GET /api/v1/grants`.
- `GET /api/v1/audit/events` (`audit.read`), `GET /api/v1/sessions`.

## Tenancy
- Tenant context is a request, not proof — server-side membership check required
  (SSO `internal/tenants`, TEN-001/002/006; `GET /api/v1/...` 404 for non-members).
- Logging enforces org/app/env from verified claims + SSO decision (`internal/authorization`).

## Health
- `GET /healthz`, `GET /readyz`, `GET /api/v1/ping` (public).

## Local Supabase Auth (LIVE, read-only discovery 2026-12-01)
- Discovery: `http://localhost:54321/auth/v1/.well-known/openid-configuration` → 200.
- Issuer: `http://127.0.0.1:54321/auth/v1` (host view; containers use `http://host.docker.internal:54321/auth/v1`).
- JWKS: `.../auth/v1/.well-known/jwks.json` → 1 key (EC ES256, P-256).
- Logging `JWKSValidator` verified against these REAL keys (tests/contract):
  refresh+parse OK; wrong-key/unknown-kid/wrong-issuer/garbage/none-alg rejected.
  This caught and fixed a real EC-curve bug (nil Curve panic → now explicit
  curve allowlist P-256/384/521 + on-curve check).
- Positive-path (real user/service tokens) BLOCKED: minting or reading tokens
  requires SSO user provisioning or secrets — forbidden (no SSO modification).

## References
- SSO AGENTS.md hard rules; `docs/IMPLEMENTATION_STATUS.md` (AUTHZ-01 VERIFIED,
  TEN-001 VERIFIED, ABAC-01 embedded OPA default-deny).
- Remaining JWKS-adjacent capabilities (service-account issuance, revocation
  windows) in SSO_REQUIRED_CAPABILITIES.md.
