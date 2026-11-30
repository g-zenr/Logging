# AGENTS.md — Logging Platform

Autonomous agent rules. Follow strictly.

## Purpose
Centralized logging, audit, activity, security/business events + authenticated
telemetry routing for all ecosystem apps. Modular monolith (Go + Chi + pgx),
Supabase Postgres compatible, OTel native.

## Start here (progressive disclosure)
1. This file.
2. `docs/agent-context/README.md` → `PROJECT_STATE.md`, `SYSTEM_MAP.md`.
3. Relevant doc in `docs/agent-context/` for the task domain.
4. `docs/integration/SSO_CONTRACT.md` for auth questions.
5. Affected source + tests (grep by domain).

## Architecture
- `cmd/api` — HTTP gateway (auth, scope enforcement, ingestion, query).
- `cmd/worker` — outbox delivery, retention, export, integrity checkpoints.
- `cmd/migrate` — goose migrations runner.
- `cmd/admin` — onboarding validation, integrity verify, retention dry-run.
- `internal/*` — domain modules with clear boundaries (see SYSTEM_MAP).
- Dependency direction: `httpapi → services → storage`; `auth/sso` are leaf deps.
- No circular imports. Explicit DI via `internal/config` + constructors.
- No new microservices inside Logging without ADR.

## Security invariants (MUST hold)
1. Fail closed. Any auth/authz error → deny. No anonymous fallback in prod.
2. SSO (Supabase Auth) is the sole identity authority. No local passwords,
   no independent JWT issuance, no competing roles/permissions.
3. Reject ID tokens as API credentials; validate access tokens only
   (issuer, audience, expiry, nbf, alg allowlist, no `none`).
4. Never trust client-supplied org/app/env; derive scope from verified
   identity + SSO policy. Strip untrusted `X-Scope-OrgID`.
5. Application × environment × organization isolation enforced at API, RLS,
   collector routing, and query proxy layers.
6. Runtime DB roles: least privilege, no BYPASSRLS, no DDL. Migrations only
   via versioned goose files.
7. Redact before persist/forward/export. Never log secrets/tokens/passwords.
8. Test fixtures (`internal/auth/testfixture`) NEVER enabled when
   `APP_ENV=production`. Startup must fail if misconfigured.
9. No secrets in repo, logs, errors, or dashboards. Scan with gitleaks config.
10. Never weaken a security test to make it pass.

## SSO integration (read-only sibling at `../SSO`)
- Treat `../SSO` as READ-ONLY. Never modify, commit, stash, reset, or stop it.
- Verified contracts live in `docs/integration/SSO_CONTRACT.md`. Do not invent
  SSO endpoints/claims. Missing capabilities → `SSO_REQUIRED_CAPABILITIES.md`.
- Auth: Supabase Auth JWT (JWKS) + optional `POST /api/v1/authorize` decision.

## Database safety
- Schema: `logging` only. Never touch other schemas.
- Remote Supabase: migrate only with explicit `DATABASE_MIGRATION_URL`,
  after inspection + backup note. Default to disposable local Postgres.
- Destructive retention is OFF unless `RETENTION_DESTRUCTIVE_ENABLED=true`
  AND `APP_ENV != production` guard passes per policy + legal holds.

## Coding standards
- Go 1.24+, `gofmt`, `go vet`, stdlib-first. Chi + net/http, pgx, goose,
  slog, OTel. No NATS/Kafka/Redis/K8s as mandatory deps.
- Parameterized SQL only. Timeouts + context cancellation everywhere.
- RFC 9457 problem details for API errors. No stack traces/SQL in responses.
- UTC timestamps; `occurred_at` vs `ingested_at` kept distinct.

## Commands
```powershell
go build ./... ; go vet ./... ; go test ./...            # unit
go test -race ./internal/...                             # race
go run ./cmd/migrate -command up                         # migrations
docker compose -p logging -f deployments/compose/docker-compose.core.yml up -d
docker compose -p logging -f deployments/compose/docker-compose.observability.yml up -d
```

## Docs & definition of done
- Update `docs/agent-context/IMPLEMENTATION_STATUS.md` + `VERIFICATION_STATUS.md`
  after each phase. IMPLEMENTED ≠ VERIFIED (VERIFIED needs evidence).
- Every behavior change ships with tests + docs + changelog note.
- Prohibited: docs-as-substitute-for-code, mock-as-proof-of-live-integration,
  destructive commands (`docker prune`, volume rm) against shared infra.
