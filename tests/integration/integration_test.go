// Integration tests against disposable PostgreSQL (never hosted Supabase).
// Run: DATABASE_URL=... go test ./tests/integration/ (via scripts/go.sh).
package integration

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/delivery"
	"github.com/g-zenr/Logging/internal/events"
	"github.com/g-zenr/Logging/internal/storage"
	"github.com/g-zenr/Logging/internal/store"
)

func testDB(t *testing.T) *storage.DB {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := storage.Connect(ctx, url, 5, 1, 10*time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(db.Close)
	return db
}

func envelope(org, app, env, cat string) *events.Envelope {
	return &events.Envelope{
		EventID: "evt-" + org + "-" + app + "-" + cat + "-" + time.Now().Format("150405.000000000"),
		OccurredAt: time.Now().UTC(), OrganizationID: org, ApplicationID: app,
		Environment: env, Service: "svc", Category: cat, Severity: "INFO",
		EventType: "test.event", Message: "hello",
		Actor:    &events.Actor{ID: "u1", Type: "user"},
		Resource: &events.Resource{Type: "doc", ID: "d1"},
	}
}

func TestAuditInsertQueryIdempotent(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	e := envelope("org001", "erp", "production", "audit")
	dup, err := store.Insert(store.WithSubject(ctx, "tester"), db, e, "tester", true)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if dup {
		t.Fatal("first insert reported duplicate")
	}
	dup, err = store.Insert(store.WithSubject(ctx, "tester"), db, e, "tester", true)
	if err != nil {
		t.Fatalf("reinsert: %v", err)
	}
	if !dup {
		t.Fatal("idempotency not detected")
	}
	m, err := store.GetByID(ctx, db, "logging.audit_events", "org001", "erp", "production", e.EventID, "tester")
	if err != nil || m == nil {
		t.Fatalf("get: %v %v", m, err)
	}
	// Scope isolation: other org sees nothing.
	m2, err := store.GetByID(ctx, db, "logging.audit_events", "org002", "erp", "production", e.EventID, "tester")
	if err != nil || m2 != nil {
		t.Fatalf("cross-org leak: %v %v", m2, err)
	}
}

func TestOutboxClaimComplete(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	e := envelope("org001", "erp", "production", "business")
	if _, err := store.Insert(store.WithSubject(ctx, "tester"), db, e, "tester", false); err != nil {
		t.Fatalf("insert: %v", err)
	}
	jobs, err := delivery.ClaimBatch(ctx, db, "test-owner", 5, time.Minute, 5)
	if err != nil || len(jobs) == 0 {
		t.Fatalf("claim: %v %d", err, len(jobs))
	}
	for _, j := range jobs {
		if j.EventID == e.EventID {
			if err := delivery.Complete(ctx, db, j, nil, false); err != nil {
				t.Fatalf("complete: %v", err)
			}
		} else {
			_ = delivery.Complete(ctx, db, j, nil, false)
		}
	}
	st, _ := delivery.GetStatus(ctx, db)
	_ = st
}

func TestAppendOnlyAudit(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	e := envelope("org001", "erp", "production", "audit")
	if _, err := store.Insert(store.WithSubject(ctx, "tester"), db, e, "tester", false); err != nil {
		t.Fatalf("insert: %v", err)
	}
	_, err := db.Pool.Exec(ctx, `UPDATE logging.audit_events SET message='tampered' WHERE event_id=$1`, e.EventID)
	if err == nil {
		t.Fatal("audit UPDATE allowed without mutation flag")
	}
}
