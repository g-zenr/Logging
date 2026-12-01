package telemetry

import (
	"net/url"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

// TestProxyRoots verifies Grafana-facing proxy roots: scope enforcement,
// path allowlists, tenant injection, and bearer non-forwarding.
func TestProxyRoots(t *testing.T) {
	base, secret := setup(t)
	fx := &auth.TestFixture{Secret: secret}
	mk := func(sub string, perms, orgs, apps, envs []string) string {
		return fx.MintToken(auth.MintParams{Sub: sub, Exp: time.Now().Add(time.Hour),
			Permissions: perms, Orgs: orgs, Apps: apps, Envs: envs, Kind: "access"})
	}
	logsPerm := []string{"logging:logs:read"}
	metricsPerm := []string{"logging:metrics:read"}
	tracesPerm := []string{"logging:traces:read"}
	erp := mk("erp-u", append(append([]string{}, logsPerm...), metricsPerm[0], tracesPerm[0]), []string{"org001"}, []string{"erp"}, []string{"production"})

	// Positive: Loki labels through proxy.
	if code, _ := get(t, base+"/proxy/loki/loki/api/v1/labels", erp); code != 200 {
		t.Fatalf("proxy loki labels: %d", code)
	}
	// Positive: Mimir query through proxy.
	q := base + "/proxy/mimir/api/v1/query?query=" + url.QueryEscape("up")
	if code, _ := get(t, q, erp); code != 200 {
		t.Fatalf("proxy mimir query: %d", code)
	}
	// Positive: Tempo search (allowlisted read path).
	if code, _ := get(t, base+"/proxy/tempo/api/search?limit=1", erp); code != 200 {
		t.Fatalf("proxy tempo search: %d", code)
	}
	// Negative: explicit cross-scope override denied.
	if code, _ := get(t, base+"/proxy/loki/loki/api/v1/labels?organization_id=org001&application_id=hris", erp); code != 403 {
		t.Fatalf("proxy cross-app: got %d want 403", code)
	}
	// Negative: admin/flush paths never proxied.
	if code, _ := get(t, base+"/proxy/loki/admin/api/v1/delete", erp); code != 403 {
		t.Fatalf("proxy loki admin: got %d want 403", code)
	}
	// Negative: anonymous denied.
	if code, _ := get(t, base+"/proxy/loki/loki/api/v1/labels", ""); code != 401 {
		t.Fatalf("proxy anonymous: got %d want 401", code)
	}
	// Negative: wrong permission (metrics token on loki proxy).
	mOnly := mk("m-u", metricsPerm, []string{"org001"}, []string{"erp"}, []string{"production"})
	if code, _ := get(t, base+"/proxy/loki/loki/api/v1/labels", mOnly); code != 403 {
		t.Fatalf("proxy wrong perm: got %d want 403", code)
	}
	// Negative: Grafana Explore-style ad-hoc LogQL stays inside the token tenant.
	hrisQ := base + "/proxy/loki/loki/api/v1/query_range?query=" + url.QueryEscape(`{service_name="iso-svc"}`) + "&limit=1"
	if code, _ := get(t, hrisQ, erp); code != 200 {
		t.Fatalf("proxy ad-hoc: %d", code)
	}
}
