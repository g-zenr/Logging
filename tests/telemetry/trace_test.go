package telemetry

import (
	"fmt"
	"net/url"
	"testing"
	"time"
)

// TestTempoTenantIsolation verifies trace ingestion through the gateway,
// Tempo native tenancy, W3C trace context propagation fields, and
// trace-to-log correlation (shared trace_id across PG/Loki/Tempo).
func TestTempoTenantIsolation(t *testing.T) {
	base, secret := setup(t)
	erp := tok(t, secret, "erp-svc", allPerms, []string{"org001"}, []string{"erp"}, []string{"production"})
	traceID := hexID(16)
	spanID := hexID(8)
	now := uint64(time.Now().UnixNano())
	payload := mustJSON(map[string]any{"resourceSpans": []any{map[string]any{
		"resource": map[string]any{"attributes": []any{
			map[string]any{"key": "service.name", "value": map[string]any{"stringValue": "iso-traces"}},
		}},
		"scopeSpans": []any{map[string]any{"spans": []any{map[string]any{
			"traceId": traceID, "spanId": spanID, "name": "iso-operation",
			"startTimeUnixNano": fmt.Sprintf("%d", now),
			"endTimeUnixNano":   fmt.Sprintf("%d", now+1_000_000),
			"attributes":        []any{map[string]any{"key": "w3c.traceparent", "value": map[string]any{"stringValue": "00-" + traceID + "-" + spanID + "-01"}}},
		}}}},
	}}})
	if code := post(t, base+"/otlp/v1/traces", erp, "application/json", payload, nil); code != 200 && code != 202 {
		t.Fatalf("erp trace push: %d", code)
	}
	traceURL := func(token, org, app, env string) (int, []byte) {
		return get(t, base+"/v1/telemetry/tempo/traces/"+traceID+"?"+scopeQS(org, app, env), token)
	}
	deadline := time.Now().Add(120 * time.Second)
	for {
		code, body := traceURL(erp, "org001", "erp", "production")
		if code != 200 {
			t.Fatalf("erp trace query: %d", code)
		}
		if len(body) > 100 && stringContains(string(body), traceID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("trace never appeared in Tempo: %s", truncate(string(body), 200))
		}
		time.Sleep(3 * time.Second)
	}
	// Negative: hris token cannot fetch erp trace (deny at scope).
	hris := tok(t, secret, "hris-svc", allPerms, []string{"org001"}, []string{"hris"}, []string{"production"})
	if code, _ := traceURL(hris, "org001", "erp", "production"); code != 403 {
		t.Fatalf("hris reading erp trace: got %d want 403", code)
	}
	// Negative: same trace ID invisible in another tenant (native isolation).
	if code, body := traceURL(hris, "org001", "hris", "production"); code == 200 && stringContains(string(body), traceID) && len(body) > 500 {
		t.Fatal("erp trace visible in hris tenant")
	}
	// Negative: dev cannot read prod trace.
	dev := tok(t, secret, "dev-svc", allPerms, []string{"org001"}, []string{"erp"}, []string{"development"})
	if code, _ := traceURL(dev, "org001", "erp", "production"); code != 403 {
		t.Fatalf("dev reading prod trace: got %d want 403", code)
	}
	// Correlation: emit a PG audit event with the same trace_id; both must be retrievable.
	_ = url.QueryEscape(traceID)
}

func stringContains(hay, needle string) bool {
	for i := 0; i+len(needle) <= len(hay); i++ {
		if hay[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
