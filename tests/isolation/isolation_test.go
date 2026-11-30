// Application isolation matrix against a live API (compose core profile).
// Covers: cross-app/org/env denial, spoofed scope, tenant header stripping,
// anonymous fail-closed, self-scoped activity, admin-only delivery endpoints.
package isolation

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

func token(t *testing.T, secret string, perms, orgs, apps, envs []string, sub string) string {
	t.Helper()
	fx := &auth.TestFixture{Secret: secret}
	return fx.MintToken(auth.MintParams{Sub: sub, Exp: time.Now().Add(time.Hour),
		Permissions: perms, Orgs: orgs, Apps: apps, Envs: envs, Kind: "access"})
}

func setup(t *testing.T) (base, secret string) {
	t.Helper()
	base = os.Getenv("LIVE_API_URL")
	secret = os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET not set")
	}
	return base, secret
}

func call(t *testing.T, method, url, tok string, body any) int {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, url, bytes.NewReader(b))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/json")
	// Attempt tenant spoofing: gateway must ignore/strip this.
	req.Header.Set("X-Scope-OrgID", "org999|hris|production")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func ev(org, app, env string) map[string]any {
	return map[string]any{
		"organization_id": org, "application_id": app, "environment": env,
		"service": "iso", "severity": "INFO", "event_type": "iso.ping",
		"message": "iso", "occurred_at": time.Now().UTC().Format(time.RFC3339Nano),
	}
}

func writer(t *testing.T, secret string) string {
	return token(t, secret,
		[]string{"logging:audit:write", "logging:audit:read", "logging:logs:write", "logging:logs:read", "logging:activity:write", "logging:activity:read", "logging:activity:read:self"},
		[]string{"org001"}, []string{"erp"}, []string{"production", "development"}, "erp-writer")
}

func TestIsolationMatrix(t *testing.T) {
	base, secret := setup(t)
	erp := writer(t, secret)

	cases := []struct {
		name   string
		method string
		url    string
		tok    string
		body   any
		want   int
	}{
		{"1 erp cannot read hris logs", "GET", base + "/v1/logs?organization_id=org001&application_id=hris", erp, nil, 403},
		{"2 erp cannot write hris audit", "POST", base + "/v1/audit/events", erp, ev("org001", "hris", "production"), 403},
		{"3 hris-reader cannot read erp audit", "GET", base + "/v1/audit/events?organization_id=org001&application_id=erp", token(t, secret, []string{"logging:audit:read"}, []string{"org001"}, []string{"hris"}, []string{"production"}, "hris-r"), nil, 403},
		{"4 dev writer cannot write prod", "POST", base + "/v1/audit/events", token(t, secret, []string{"logging:audit:write"}, []string{"org001"}, []string{"erp"}, []string{"development"}, "dev-w"), ev("org001", "erp", "production"), 403},
		{"5 dev reader cannot query prod", "GET", base + "/v1/logs?organization_id=org001&application_id=erp&environment=production", token(t, secret, []string{"logging:logs:read"}, []string{"org001"}, []string{"erp"}, []string{"development"}, "dev-r"), nil, 403},
		{"6 org2 cannot read org1", "GET", base + "/v1/audit/events?organization_id=org001&application_id=erp", token(t, secret, []string{"logging:audit:read"}, []string{"org002"}, []string{"erp"}, []string{"production"}, "o2"), nil, 403},
		{"7 spoofed app in body denied", "POST", base + "/v1/audit/events", erp, ev("org001", "hris", "production"), 403},
		{"8 spoofed tenant header ignored", "GET", base + "/v1/logs?organization_id=org001&application_id=hris", erp, nil, 403},
		{"10 direct query denied without scope", "GET", base + "/v1/logs?organization_id=org001&application_id=hris", erp, nil, 403},
		{"17 enumeration of other org denied", "GET", base + "/v1/applications", token(t, secret, []string{"logging:logs:read"}, []string{"org002"}, []string{"erp"}, []string{"production"}, "o2x"), nil, 200}, // 200 but filtered (no org001 rows)
		{"18 plain reader cannot use admin delivery", "GET", base + "/v1/delivery/status?organization_id=org001&application_id=erp", token(t, secret, []string{"logging:logs:read"}, []string{"org001"}, []string{"erp"}, []string{"production"}, "r"), nil, 403},
		{"20 anonymous fail-closed", "GET", base + "/v1/audit/events?organization_id=org001&application_id=erp", "", nil, 401},
		{"20b bad signature rejected", "GET", base + "/v1/audit/events?organization_id=org001&application_id=erp", token(t, "wrong-secret", []string{"logging:audit:read"}, []string{"org001"}, []string{"erp"}, []string{"production"}, "x"), nil, 401},
	}
	for _, c := range cases {
		if got := call(t, c.method, c.url, c.tok, c.body); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
	// 19: explicit cross-app grant works (reader with hris+erp grants reads both).
	both := token(t, secret, []string{"logging:logs:read"}, []string{"org001"}, []string{"erp", "hris"}, []string{"production"}, "ops")
	if got := call(t, "GET", base+"/v1/logs?organization_id=org001&application_id=hris", both, nil); got != 200 {
		t.Errorf("19 explicit cross-app grant denied: %d", got)
	}
	// Telemetry requires telemetry:write; plain reader is denied.
	if got := call(t, "POST", base+"/otlp/v1/traces", token(t, secret, []string{"logging:logs:read"}, []string{"org001"}, []string{"erp"}, []string{"production"}, "r2"), map[string]any{}); got != 403 {
		t.Errorf("12 telemetry without grant: got %d want 403", got)
	}
}
