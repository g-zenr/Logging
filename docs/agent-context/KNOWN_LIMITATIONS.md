# Known limitations (honest)
- Remote Supabase: never attempted (no credentials) → Supabase connectivity UNVERIFIED.
- SSO live integration: mock/fixture-tested only; JWKS values + authorize liveness BLOCKED on SSO dev.
- Loki/Tempo/Mimir live push: configs written, not yet run (next: core profile up).
- Grafana SSO OAuth: values pending; anonymous/local admin policy documented, not live-tested.
- Query cursor: limit-based paging implemented; opaque cursor format deferred.
- Retention execution: dry-run only; destructive path gated and untested by design.
- Perf numbers: not yet measured (laptop-safe workload TBD).
- Python/TS SDKs: code-complete, runtime-tested only via examples (no CI yet).
