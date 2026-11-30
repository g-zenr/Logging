# SSO contract (verified 2026-12-01; re-inspected at SSO rev 9e3cce4)

Source: read-only sibling `../SSO`. Do NOT modify.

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

## Authorization API (verified: `SSO/api/openapi.yaml`, unchanged at 9e3cce4)
- `POST /api/v1/authorize` Bearer JWT
- Request: `{tenant_id, subject_id, action, resource, resource_id?, attributes?, relationships?, application?, mfa?, step_up_fresh?}`
- Response: `{decision_id, effect: allow|deny, reason_codes, policy_version}`
- Default-deny: invalid input never yields an allow.
- Logging uses it as fallback/remote check (`internal/sso/client.go`); absence or error → deny.

## Registry APIs (new at 9e3cce4, contract observed, liveness pending)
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

## References
- SSO AGENTS.md hard rules; `docs/IMPLEMENTATION_STATUS.md` (AUTHZ-01 VERIFIED,
  TEN-001 VERIFIED, ABAC-01 embedded OPA default-deny).
- OIDC discovery/JWKS concrete values: NOT yet observed → capability required
  (see SSO_REQUIRED_CAPABILITIES.md).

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

## Authorization API (verified: `SSO/api/openapi.yaml`)
- `POST /api/v1/authorize` Bearer JWT
- Request: `{tenant_id, subject_id, action, resource, resource_id?, attributes?, relationships?, application?, mfa?, step_up_fresh?}`
- Response: `{decision_id, effect: allow|deny, reason_codes, obligations?, policy_version}`
- Default-deny: invalid input never yields allow.
- Logging uses it as fallback/remote check (`internal/sso/client.go`); absence or error → deny.

## Tenancy
- Tenant context is a request, not proof — server-side membership check required
  (SSO `internal/tenants`, TEN-001/002/006; `GET /api/v1/...` 404 for non-members).
- Logging enforces org/app/env from verified claims + SSO decision (`internal/authorization`).

## Health
- `GET /healthz`, `GET /readyz`, `GET /api/v1/ping` (public).

## References
- SSO AGENTS.md hard rules; `docs/IMPLEMENTATION_STATUS.md` (AUTHZ-01 VERIFIED,
  TEN-01 VERIFIED, ABAC-01 embedded OPA default-deny).
- OIDC discovery/JWKS endpoints: NOT yet observed in SSO repo (no static config
  found) → capability required (see SSO_REQUIRED_CAPABILITIES.md).
