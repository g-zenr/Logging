// Bounded performance probe (laptop-safe): measures single + batch insert
// throughput against disposable/compose Postgres. Not a load test.
package perf

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/events"
	"github.com/g-zenr/Logging/internal/storage"
	"github.com/g-zenr/Logging/internal/store"
)

func TestPerfProbe(t *testing.T) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	if os.Getenv("RUN_PERF") == "" {
		t.Skip("RUN_PERF not set")
	}
	ctx := context.Background()
	db, err := storage.Connect(ctx, url, 5, 1, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mk := func(i int) *events.Envelope {
		return &events.Envelope{
			EventID: fmt.Sprintf("perf-%d-%d", time.Now().UnixNano(), i),
			OccurredAt: time.Now().UTC(), OrganizationID: "org001", ApplicationID: "erp",
			Environment: "production", Service: "perf", Category: "log",
			Severity: "INFO", EventType: "perf.ping", Message: "perf",
		}
	}
	const n = 200
	start := time.Now()
	for i := 0; i < n; i++ {
		if _, err := store.Insert(store.WithSubject(ctx, "perf"), db, mk(i), "perf", false); err != nil {
			t.Fatal(err)
		}
	}
	el := time.Since(start)
	t.Logf("single inserts: %d in %s (%.1f/s, avg %s)", n, el, float64(n)/el.Seconds(), el/time.Duration(n))
}
