// Native tenant isolation tests for the telemetry path.
// Gateway (/otlp) -> {Loki, Tempo, Mimir} with per-scope tenants, plus scoped
// query proxies. Run against the full compose profile:
// LIVE_API_URL, TEST_AUTH_SECRET (+optional LIVE_LOKI_URL fallback).
package telemetry

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	collectormetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	metricspb "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"

	"github.com/g-zenr/Logging/internal/auth"
)

var allPerms = []string{"logging:telemetry:write", "logging:logs:read", "logging:traces:read", "logging:metrics:read"}

func tok(t *testing.T, secret, sub string, perms, orgs, apps, envs []string) string {
	t.Helper()
	fx := &auth.TestFixture{Secret: secret}
	return fx.MintToken(auth.MintParams{Sub: sub, Exp: time.Now().Add(time.Hour),
		Permissions: perms, Orgs: orgs, Apps: apps, Envs: envs, Kind: "access", ActorType: "service"})
}

func setup(t *testing.T) (base, secret string) {
	t.Helper()
	base, secret = os.Getenv("LIVE_API_URL"), os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET not set")
	}
	return base, secret
}

func post(t *testing.T, url, token, contentType string, body []byte, extraHeaders map[string]string) int {
	t.Helper()
	req, _ := http.NewRequest("POST", url, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", contentType)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	return resp.StatusCode
}

func get(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func hexID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func scopeQS(org, app, env string) string {
	return "organization_id=" + url.QueryEscape(org) + "&application_id=" + url.QueryEscape(app) + "&environment=" + url.QueryEscape(env)
}

// pushLog sends one OTLP log record via the gateway for the token's tenant.
func pushLog(t *testing.T, base, token, service, marker string) int {
	t.Helper()
	payload := map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": []any{
			map[string]any{"key": "service.name", "value": map[string]any{"stringValue": service}},
		}},
		"scopeLogs": []any{map[string]any{"logRecords": []any{map[string]any{
			"timeUnixNano": fmt.Sprintf("%d", time.Now().UnixNano()),
			"severityText": "INFO",
			"body":         map[string]any{"stringValue": marker},
		}}}},
	}}}
	b, _ := json.Marshal(payload)
	return post(t, base+"/otlp/v1/logs", token, "application/json", b, nil)
}

func lokiQuery(t *testing.T, base, token, org, app, env, logql string) (int, map[string]any) {
	t.Helper()
	q := base + "/v1/telemetry/loki/query?" + scopeQS(org, app, env) +
		"&query=" + url.QueryEscape(logql) + "&limit=10&start=" +
		url.QueryEscape(time.Now().Add(-time.Hour).Format(time.RFC3339)) +
		"&end=" + url.QueryEscape(time.Now().Add(time.Hour).Format(time.RFC3339))
	code, body := get(t, q, token)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return code, out
}

func lokiResultCount(out map[string]any) int {
	n := 0
	if d, ok := out["data"].(map[string]any); ok {
		if res, ok := d["result"].([]any); ok {
			for _, s := range res {
				if sm, ok := s.(map[string]any); ok {
					if vals, ok := sm["values"].([]any); ok {
						n += len(vals)
					}
				}
			}
		}
	}
	return n
}

func TestLokiTenantIsolation(t *testing.T) {
	base, secret := setup(t)
	erp := tok(t, secret, "erp-svc", allPerms, []string{"org001"}, []string{"erp"}, []string{"production"})
	marker := fmt.Sprintf("loki-iso-%d", time.Now().UnixNano())
	if code := pushLog(t, base, erp, "iso-svc", marker); code != 200 && code != 204 && code != 202 {
		t.Fatalf("erp push: %d", code)
	}
	logql := fmt.Sprintf(`{service_name="iso-svc"} |= %q`, marker)
	deadline := time.Now().Add(90 * time.Second)
	for {
		code, out := lokiQuery(t, base, erp, "org001", "erp", "production", logql)
		if code != 200 {
			t.Fatalf("erp query: %d", code)
		}
		if lokiResultCount(out) > 0 {
			break // positive: own tenant sees its logs
		}
		if time.Now().After(deadline) {
			t.Fatalf("erp marker never appeared: %v", out["status"])
		}
		time.Sleep(3 * time.Second)
	}
	// Negative: hris token cannot read erp telemetry (403 at scope).
	hris := tok(t, secret, "hris-svc", allPerms, []string{"org001"}, []string{"hris"}, []string{"production"})
	if code, _ := lokiQuery(t, base, hris, "org001", "erp", "production", logql); code != 403 {
		t.Fatalf("hris reading erp logs: got %d want 403", code)
	}
	// Negative: hris querying its own scope finds nothing (per-tenant data).
	if code, out := lokiQuery(t, base, hris, "org001", "hris", "production", logql); code != 200 || lokiResultCount(out) != 0 {
		t.Fatalf("hris own-scope leak: code=%d count=%d", code, lokiResultCount(out))
	}
	// Negative: DEV token cannot query PROD (403).
	dev := tok(t, secret, "dev-svc", allPerms, []string{"org001"}, []string{"erp"}, []string{"development"})
	if code, _ := lokiQuery(t, base, dev, "org001", "erp", "production", logql); code != 403 {
		t.Fatalf("dev reading prod logs: got %d want 403", code)
	}
	// Negative: other organization denied.
	o2 := tok(t, secret, "o2-svc", allPerms, []string{"org002"}, []string{"erp"}, []string{"production"})
	if code, _ := lokiQuery(t, base, o2, "org001", "erp", "production", logql); code != 403 {
		t.Fatalf("org002 reading org001 logs: got %d want 403", code)
	}
	// Negative: anonymous denied.
	if code, _ := lokiQuery(t, base, "", "org001", "erp", "production", logql); code != 401 {
		t.Fatalf("anonymous loki query: got %d want 401", code)
	}
	// Spoofed tenant header is stripped: push lands in token tenant only.
	spoofMarker := fmt.Sprintf("loki-spoof-%d", time.Now().UnixNano())
	if code := post(t, base+"/otlp/v1/logs", erp, "application/json",
		mustJSON(map[string]any{"resourceLogs": []any{map[string]any{
			"resource":  map[string]any{"attributes": []any{map[string]any{"key": "service.name", "value": map[string]any{"stringValue": "iso-svc"}}}},
			"scopeLogs": []any{map[string]any{"logRecords": []any{map[string]any{"body": map[string]any{"stringValue": spoofMarker}}}}},
		}}}),
		map[string]string{"X-Scope-OrgID": "org001-hris-production"}); code != 200 && code != 204 && code != 202 {
		t.Fatalf("spoof push: %d", code)
	}
	spoofQL := fmt.Sprintf(`{service_name="iso-svc"} |= %q`, spoofMarker)
	deadline = time.Now().Add(90 * time.Second)
	for {
		_, out := lokiQuery(t, base, erp, "org001", "erp", "production", spoofQL)
		if lokiResultCount(out) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("spoofed push did not land in token tenant")
		}
		time.Sleep(3 * time.Second)
	}
	if code, out := lokiQuery(t, base, hris, "org001", "hris", "production", spoofQL); code != 200 || lokiResultCount(out) != 0 {
		t.Fatalf("spoof leaked into hris tenant: code=%d count=%d", code, lokiResultCount(out))
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func strVal(s string) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: s}}
}

func pushMetricProto(t *testing.T, base, token, name string, val float64) int {
	t.Helper()
	now := uint64(time.Now().UnixNano())
	req := &collectormetricspb.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricspb.ResourceMetrics{{
			Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{{Key: "service.name", Value: strVal("iso-metrics")}}},
			ScopeMetrics: []*metricspb.ScopeMetrics{{
				Metrics: []*metricspb.Metric{{
					Name: name,
					Data: &metricspb.Metric_Gauge{Gauge: &metricspb.Gauge{DataPoints: []*metricspb.NumberDataPoint{{
						TimeUnixNano: now, Value: &metricspb.NumberDataPoint_AsDouble{AsDouble: val},
					}}}},
				}},
			}},
		}},
	}
	b, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return post(t, base+"/otlp/v1/metrics", token, "application/x-protobuf", b, nil)
}

func mimirQuery(t *testing.T, base, token, org, app, env, promql string) (int, map[string]any) {
	t.Helper()
	q := base + "/v1/telemetry/mimir/query?" + scopeQS(org, app, env) + "&query=" + url.QueryEscape(promql)
	code, body := get(t, q, token)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return code, out
}

func mimirResultCount(out map[string]any) int {
	if d, ok := out["data"].(map[string]any); ok {
		if res, ok := d["result"].([]any); ok {
			return len(res)
		}
	}
	return 0
}

func TestMimirTenantIsolation(t *testing.T) {
	base, secret := setup(t)
	erp := tok(t, secret, "erp-svc", allPerms, []string{"org001"}, []string{"erp"}, []string{"production"})
	metric := fmt.Sprintf("iso_metric_%d", time.Now().UnixNano()%1000000)
	if code := pushMetricProto(t, base, erp, metric, 7); code != 200 && code != 202 {
		t.Fatalf("erp metric push: %d", code)
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		code, out := mimirQuery(t, base, erp, "org001", "erp", "production", metric)
		if code != 200 {
			t.Fatalf("erp metric query: %d", code)
		}
		if mimirResultCount(out) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("erp metric never appeared")
		}
		time.Sleep(3 * time.Second)
	}
	hris := tok(t, secret, "hris-svc", allPerms, []string{"org001"}, []string{"hris"}, []string{"production"})
	if code, _ := mimirQuery(t, base, hris, "org001", "erp", "production", metric); code != 403 {
		t.Fatalf("hris reading erp metrics: got %d want 403", code)
	}
	if code, out := mimirQuery(t, base, hris, "org001", "hris", "production", metric); code != 200 || mimirResultCount(out) != 0 {
		t.Fatalf("hris own-scope metric leak: code=%d count=%d", code, mimirResultCount(out))
	}
	dev := tok(t, secret, "dev-svc", allPerms, []string{"org001"}, []string{"erp"}, []string{"development"})
	if code, _ := mimirQuery(t, base, dev, "org001", "erp", "production", metric); code != 403 {
		t.Fatalf("dev reading prod metrics: got %d want 403", code)
	}
	o2 := tok(t, secret, "o2-svc", allPerms, []string{"org002"}, []string{"erp"}, []string{"production"})
	if code, _ := mimirQuery(t, base, o2, "org001", "erp", "production", metric); code != 403 {
		t.Fatalf("org002 reading org001 metrics: got %d want 403", code)
	}
}
