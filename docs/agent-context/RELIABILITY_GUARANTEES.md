# Reliability guarantees (honest, with chaos evidence 2026-12-02)
Guaranteed: critical events acked only after durable PG commit; idempotent
redelivery via scoped event_id (duplicates → 1 row, verified); retries with
backoff+jitter; DLQ + replay (drain 0 verified after worker kill); worker crash
recovery via leases; API/DB/backend outages fail fast (ready 503 in ~3s, no
hang, no phantom writes, counts stable); saturation sheds via 429 with zero
loss of accepted events (600 → 237 accepted, 363×429, persisted == accepted).
NOT guaranteed: zero loss when PG itself is down (writes fail fast, SDK must
buffer/retry); exactly-once network delivery; Alloy OTel legs memory-bounded;
protection against privileged DB superuser tampering (threat model documented).
Disk exhaustion, destructive remote retention, and SSO-infra interference were
deliberately NOT tested (documented).
