# Chaos & resilience results (all bounded, laptop-safe, SSO untouched)

## API crash (2026-12-01)
- `docker stop logging-api` → push fails fast (connection refused, 2.3s), PG intact.
- Alertmanager: `TestLoggingAPIDown` + `LoggingAPIDown` firing in Prometheus AND Alertmanager; webhook delivered to local echo receiver (verified POST /alert payload).
- `docker start` → /health/ready 200; all alerts resolved; log count stable (no phantom writes, no loss).

## Worker crash (2026-12-01)
- `docker stop logging-worker` → ingested events queue (pending=1); `docker start` → drained to 0, dead_letters=0.

## Database pause (2026-12-01)
- `docker pause logging-postgres` → /health/ready 503 in ~3.2s (fail-fast, no hang); ingest rejects at auth layer first (401 without token); unpause → ready; count stable at 204.

## Loki/Mimir outage (2026-12-01)
- `docker stop logging-loki logging-mimir` → gateway OTLP without token 401 (auth first); API ready unaffected; restart → /ready 200.

## Object storage outage (2026-12-01)
- `docker stop logging-s3mock` → API ready; outbox unaffected (NoopArchiver local; S3 archiver is an extension point).

## Duplicates (automated: tests/chaos)
- Same event_id twice → 202 + 202, exactly 1 row (scoped idempotency).

## Fail-closed gateway (automated: tests/chaos)
- No token → 401; bad token → 401; missing perm → 403; unknown signal → 404.

## Saturation (automated: tests/perf flood)
- 8 workers × 75 = 600 events in 0.38s → 237 accepted (631 rps), 363 shed with 429, 0 errors; p50 4.4ms p95 39.9ms p99 57.6ms; persisted count == accepted (zero loss, zero phantom).

## SSO unavailability (automated: internal/sso)
- HTTP 500 / unreachable / ambiguous effect → deny in all cases.

## Not attempted (documented)
- Disk exhaustion (risk to shared laptop); destructive retention on remote (forbidden); killing SSO containers (forbidden); unencrypted-DB or prod-role downgrades (forbidden).
