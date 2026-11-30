# Next steps (executable)
1. `go run ./cmd/admin -command validate-onboarding -file deployments/onboarding-template.yaml` (needs yaml dep tidy in docker).
2. CI workflows (.github/workflows) + gitleaks config + OpenAPI lint.
3. Core compose up + API smoke (test-auth fixture, non-prod) + worker drain check.
4. Observability compose up + config validation + Grafana login.
5. E2E matrix tests/isolation (20 cases) + reliability chaos checklist.
6. Reinspect SSO, wire live JWKS/authorize, record evidence.
7. Perf smoke (p50/p95, ingestion rps) + resource notes.
8. Final report + git push.
