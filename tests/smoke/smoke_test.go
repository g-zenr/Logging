// Live smoke test against a running API (core compose profile).
// Run: LIVE_API_URL=http://localhost:8081 TEST_AUTH_SECRET=dev-only-secret
//      go test -count=1 ./tests/smoke/   (via docker; never in CI by default)
package smoke

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

func live(t *testing.T) (string, string) {
	t.Helper()
	base := os.Getenv("LIVE_API_URL")
	secret := os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET not set")
	}
	fx := &auth.TestFixture{Secret: secret}
	tok := fx.MintToken(auth.MintParams{Sub: "smoke-user", Exp: time.Now().Add(time.Hour),
		Permissions: []string{"logging:logs:write", "logging:logs:read", "logging:audit:write", "logging:audit:read", "logging:audit:integrity:verify", "logging:activity:write", "logging:activity:read", "logging:security:write", "logging:business:write", "logging:admin", "logging:telemetry:write"},
		Orgs: []string{"org001"}, Apps: []string{"erp"}, Envs: []string{"production", "development"}, Kind: "access"})
	return base, tok
}

func do(t *testing.T, method, url, tok string, body any) (int, string) {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.String()
}

func ev() map[string]any {
	return map[string]any{
		"organization_id": "org001", "application_id": "erp", "environment": "production",
		"service": "smoke", "severity": "INFO", "event_type": "smoke.ping", "message": "smoke test",
		"occurred_at": time.Now().UTC().Format(time.RFC3339Nano),
		"actor":       map[string]any{"id": "smoke-user", "type": "user"},
	}
}

func TestLiveSmoke(t *testing.T) {
	base, tok := live(t)
	for _, p := range []string{"/v1/logs", "/v1/activity/events", "/v1/audit/events", "/v1/security/events", "/v1/business/events"} {
		code, out := do(t, "POST", base+p, tok, ev())
		if code != 202 {
			t.Fatalf("%s: got %d: %s", p, code, out)
		}
	}
	code, out := do(t, "GET", base+"/v1/audit/events?organization_id=org001&application_id=erp&limit=5", tok, nil)
	if code != 200 {
		t.Fatalf("query: %d %s", code, out)
	}
	code, _ = do(t, "GET", base+"/v1/audit/events?organization_id=org002&application_id=erp&limit=5", tok, nil)
	if code != 403 {
		t.Fatalf("cross-org not denied: %d", code)
	}
	code, out = do(t, "POST", base+"/v1/audit/integrity/verify", tok, map[string]any{"organization_id": "org001", "application_id": "erp", "environment": "production", "category": "audit"})
	if code != 200 {
		t.Fatalf("integrity: %d %s", code, out)
	}
	// No-auth must fail closed.
	code, _ = do(t, "GET", base+"/v1/audit/events?organization_id=org001&application_id=erp", "", nil)
	if code != 401 {
		t.Fatalf("anonymous not rejected: %d", code)
	}
}
