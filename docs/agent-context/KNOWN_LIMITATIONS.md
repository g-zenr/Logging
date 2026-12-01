# Known limitations (honest)
- Remote Supabase: UNREACHABLE from here (DNS NXDOMAIN) + no credentials → UNVERIFIED; local postgres:17 used; schema is plain-SQL compatible.
- SSO positive-path tokens + Grafana interactive login: BLOCKED on SSO-provisioned user/OAuth client (forbidden to self-provision); negative-path JWKS interop VERIFIED against live keys.
- Tempo: /status/* drops connections and /ready flaps during single-node ring bootstrap; ingest/query data path VERIFIED.
- Mimir OTLP JSON ingestion accepted-but-not-persisted (experimental); protobuf VERIFIED — SDKs must send protobuf for metrics.
- Query cursor: limit-based paging implemented; opaque cursor format deferred.
- Retention execution: verified locally only; destructive path refuses production + requires explicit confirm + legal-hold clearance.
- Perf numbers: single-laptop probes (flood 631 rps accepted w/ 429 shedding; query p50 0.7ms); not a capacity claim.
- govulncheck re-run incl. otlp-proto pending (local vuln-DB fetch timed out; CI runs it).
