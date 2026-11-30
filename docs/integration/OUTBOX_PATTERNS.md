# Source-side transactional outbox patterns (Go / Python / TypeScript)

Principle: in the SAME database transaction as the business change, insert the
business event into a local `outbox` table. A relay publishes to Logging with the
STABLE event_id; Logging deduplicates by scoped (org/app/env/category/event_id).
At-least-once + idempotency — never claim exactly-once.

## Go (pgx)
```go
tx, _ := pool.Begin(ctx)
_, err = tx.Exec(ctx, `UPDATE payroll SET status='approved' WHERE id=$1`, id)
payload, _ := json.Marshal(map[string]any{
  "event_id": stableUUID, "occurred_at": time.Now().UTC(),
  "organization_id": "org001", "application_id": "erp", "environment": "production",
  "event_type": "payroll.approved", "severity": "INFO", "category": "business",
})
_, err = tx.Exec(ctx, `INSERT INTO app_outbox(event_id, payload) VALUES($1,$2)`, stableUUID, string(payload))
err = tx.Commit(ctx)
// relay: SELECT ... FOR UPDATE SKIP LOCKED; POST /v1/business/events; DELETE on 202/207-ok.
```

## Python (psycopg)
```python
with conn.transaction():
    cur.execute("UPDATE payroll SET status='approved' WHERE id=%s", (payroll_id,))
    cur.execute("INSERT INTO app_outbox(event_id, payload) VALUES(%s,%s)", (event_id, Json(payload)))
# relay with SELECT ... FOR UPDATE SKIP LOCKED, POST, DELETE; exp backoff + jitter.
```

## TypeScript (pg)
```ts
const client = await pool.connect();
try {
  await client.query("BEGIN");
  await client.query("UPDATE payroll SET status='approved' WHERE id=$1", [id]);
  await client.query("INSERT INTO app_outbox(event_id, payload) VALUES($1,$2)", [eventId, payload]);
  await client.query("COMMIT");
} finally { client.release(); }
// relay: claim with SKIP LOCKED, fetch to Logging, delete on 202/207-ok.
```

Relay rules: bounded batch (<=500), per-event 207 handling, exponential backoff
with jitter, circuit breaker on 5xx/auth failure, never log tokens, stop on
revoked credentials and page the operator.
