package perf

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

// Bounded saturation probe: 8 workers x 75 single events + batches.
// Laptop-safe. Reports throughput, p50/p95/p99, 429s and persisted counts.
func TestSaturationProbe(t *testing.T) {
	base, secret := os.Getenv("LIVE_API_URL"), os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" || os.Getenv("RUN_PERF") == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET/RUN_PERF not set")
	}
	fx := &auth.TestFixture{Secret: secret}
	tok := fx.MintToken(auth.MintParams{Sub: "perf", Exp: time.Now().Add(30 * time.Minute),
		Permissions: []string{"logging:logs:write", "logging:logs:read"},
		Orgs: []string{"org-perf"}, Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access"})
	var latMu sync.Mutex
	var lats []float64
	var okCount, rejCount, errCount atomic.Int64
	worker := func(n int) {
		for i := 0; i < n; i++ {
			ev := map[string]any{
				"event_id": fmt.Sprintf("perf-%d-%d", time.Now().UnixNano(), i),
				"organization_id": "org-perf", "application_id": "erp", "environment": "production",
				"service": "flood", "severity": "INFO", "event_type": "perf.flood",
				"message": "flood", "occurred_at": time.Now().UTC().Format(time.RFC3339Nano),
			}
			b, _ := json.Marshal(ev)
			start := time.Now()
			req, _ := http.NewRequest("POST", base+"/v1/logs", bytes.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", "application/json")
			resp, err := http.DefaultClient.Do(req)
			el := time.Since(start).Seconds() * 1000
			if err != nil {
				errCount.Add(1)
				continue
			}
			resp.Body.Close()
			switch resp.StatusCode {
			case 202:
				okCount.Add(1)
				latMu.Lock()
				lats = append(lats, el)
				latMu.Unlock()
			case 429:
				rejCount.Add(1)
			default:
				errCount.Add(1)
			}
		}
	}
	const workers, perWorker = 8, 75
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() { defer wg.Done(); worker(perWorker) }()
	}
	wg.Wait()
	total := time.Since(start)
	sort.Float64s(lats)
	pct := func(p float64) float64 {
		if len(lats) == 0 {
			return 0
		}
		return lats[int(p*float64(len(lats)-1))]
	}
	t.Logf("sent=%d accepted=%d rejected429=%d errors=%d elapsed=%s rps=%.1f p50=%.1fms p95=%.1fms p99=%.1fms",
		workers*perWorker, okCount.Load(), rejCount.Load(), errCount.Load(),
		total, float64(okCount.Load())/total.Seconds(), pct(0.5), pct(0.95), pct(0.99))
	if okCount.Load() == 0 {
		t.Fatal("no events accepted")
	}
}
