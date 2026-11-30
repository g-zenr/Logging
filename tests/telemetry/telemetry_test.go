// OTLP telemetry path test: gateway (/otlp) -> Alloy -> Loki, tenant-injected.
package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

func TestOTLPPath(t *testing.T) {
	base := os.Getenv("LIVE_API_URL")
	secret := os.Getenv("TEST_AUTH_SECRET")
	loki := os.Getenv("LIVE_LOKI_URL")
	if base == "" || secret == "" || loki == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET/LIVE_LOKI_URL not set")
	}
	fx := &auth.TestFixture{Secret: secret}
	tok := fx.MintToken(auth.MintParams{Sub: "otel-svc", Exp: time.Now().Add(time.Hour),
		Permissions: []string{"logging:telemetry:write"}, Orgs: []string{"org001"},
		Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access",
		ActorType: "service"})
	marker := fmt.Sprintf("otlp-smoke-%d", time.Now().UnixNano())
	payload := map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": []any{
			map[string]any{"key": "service.name", "value": map[string]any{"stringValue": "smoke-svc"}},
		}},
		"scopeLogs": []any{map[string]any{"logRecords": []any{map[string]any{
			"timeUnixNano": fmt.Sprintf("%d", time.Now().UnixNano()),
			"severityText": "INFO",
			"body":         map[string]any{"stringValue": marker},
		}}}},
	}}}
	b, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", base+"/otlp/v1/logs", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	// Spoof attempt: must be stripped/replaced by the gateway.
	req.Header.Set("X-Scope-OrgID", "evil|hack|prod")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 202 {
		t.Fatalf("otlp push: %d", resp.StatusCode)
	}
	// Poll Loki for the marker (tenant logging-system per Alloy config).
	q := url.QueryEscape(fmt.Sprintf(`{exporter="OTLP"} |= %q`, marker))
	deadline := time.Now().Add(60 * time.Second)
	for {
		lr, _ := http.NewRequest("GET", loki+"/loki/api/v1/query_range?query="+q+"&limit=5", nil)
		lr.Header.Set("X-Scope-OrgID", "logging-system")
		lresp, err := http.DefaultClient.Do(lr)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Status string `json:"status"`
			Data   struct {
				Result []any `json:"result"`
			} `json:"data"`
		}
		_ = json.NewDecoder(lresp.Body).Decode(&out)
		lresp.Body.Close()
		if len(out.Data.Result) > 0 {
			return // VERIFIED: gateway -> Alloy -> Loki
		}
		if time.Now().After(deadline) {
			t.Fatalf("marker %q not found in Loki within 60s (status %s)", marker, out.Status)
		}
		time.Sleep(3 * time.Second)
	}
}
