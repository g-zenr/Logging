# Event classification & delivery classes
- audit: append-only, no sampling, hash-chained, outbox-critical.
- security: no sampling, restricted read perms.
- business: no sampling for designated types; transactional outbox at source.
- activity: standard class (batch, retry, bounded buffers).
- log (operational): telemetry class (sampling/filtering allowed) + PG mirror for query.
- traces/metrics: telemetry class via OTLP → Alloy → Tempo/Mimir/Prom.
Critical: durable commit before ack; at-least-once + idempotency (NOT exactly-once).
Batch: 1..500, partial acceptance with per-event 207 results (documented, not atomic).
