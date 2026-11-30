# ADR 0003 — Supabase Auth + SSO authorize API, no competing identity
Date: 2026-12-01. Status: accepted.
Context: sibling SSO owns identity; Logging must not fork users/roles/tokens.
Decision: validate Supabase-issued access JWTs via JWKS (issuer/aud/exp/nbf/alg);
reject ID tokens; optional remote `POST /api/v1/authorize` check; test fixture
confined to non-production. Permissions are conceptual `logging:*` names mapped
to SSO policy; scope (org/app/env) enforced on every decision.
