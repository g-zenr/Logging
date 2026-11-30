# Reliability guarantees (honest)
Guaranteed: critical events acked only after durable PG commit; idempotent
redelivery via scoped event_id; retries with backoff+jitter; DLQ + replay;
worker crash recovery via leases; Alloy prometheus.remote_write persists via its
WAL and retries.
NOT guaranteed: zero loss when PG itself is down (writes fail fast, SDK must
buffer/retry); exactly-once network delivery; Loki as audit ledger (PG is);
Alloy OTel legs are memory-bounded with retry queues (no persistent WAL there —
size them, monitor `alloy` queue metrics, shed telemetry-class traffic first);
protection against privileged DB superuser tampering (threat model documented).
