package chaos

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

// TestGatewayFailClosed verifies deterministic gateway behavior: bad auth,
// unknown signals and missing permissions are rejected (never silently
// accepted). Backend-down behavior (502, PG unaffected) was verified live
// via docker stop logging-loki (see docs/runbooks/CHAOS_RESULTS.md).
func TestGatewayFailClosed(t *testing.T) {
	base, secret := chaosTok(t)
	fx := &auth.TestFixture{Secret: secret}
	noperm := fx.MintToken(auth.MintParams{Sub: "nobody", Exp: time.Now().Add(time.Hour),
		Permissions: []string{"logging:logs:read"},
		Orgs: []string{"org-chaos"}, Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access"})
	payload := []byte(`{"resourceLogs":[]}`)
	do := func(token, path string) int {
		req, _ := http.NewRequest("POST", base+path, bytes.NewReader(payload))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := do("", "/otlp/v1/logs"); code != 401 {
		t.Fatalf("anonymous otlp: %d", code)
	}
	if code := do("garbage", "/otlp/v1/logs"); code != 401 {
		t.Fatalf("bad token otlp: %d", code)
	}
	if code := do(noperm, "/otlp/v1/logs"); code != 403 {
		t.Fatalf("unpermitted otlp: %d", code)
	}
	good := fx.MintToken(auth.MintParams{Sub: "svc", Exp: time.Now().Add(time.Hour),
		Permissions: []string{"logging:telemetry:write"},
		Orgs: []string{"org-chaos"}, Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access"})
	if code := do(good, "/otlp/v1/nonsense"); code != 404 {
		t.Fatalf("unknown signal: %d", code)
	}
}
