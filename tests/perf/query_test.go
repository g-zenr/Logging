package perf

import (
	"net/http"
	"net/url"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

// Query latency probe: 50 scoped audit queries, reports p50/p95/p99.
func TestQueryLatency(t *testing.T) {
	base, secret := os.Getenv("LIVE_API_URL"), os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" || os.Getenv("RUN_PERF") == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET/RUN_PERF not set")
	}
	fx := &auth.TestFixture{Secret: secret}
	tok := fx.MintToken(auth.MintParams{Sub: "perf", Exp: time.Now().Add(30 * time.Minute),
		Permissions: []string{"logging:audit:read"},
		Orgs: []string{"org-perf"}, Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access"})
	q := base + "/v1/audit/events?organization_id=org-perf&application_id=erp&environment=production&limit=50"
	var lats []float64
	for i := 0; i < 50; i++ {
		start := time.Now()
		req, _ := http.NewRequest("GET", q, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		lats = append(lats, time.Since(start).Seconds()*1000)
	}
	sort.Float64s(lats)
	_ = url.QueryEscape
	t.Logf("query n=50 p50=%.1fms p95=%.1fms p99=%.1fms", lats[24], lats[47], lats[49])
}
