package chaos

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

// Worker crash + drain is orchestrated via docker in runbooks; this test
// provides the ingest/query primitives. Full chaos matrix with measured
// counts is recorded in docs/runbooks/CHAOS_RESULTS.md.
func chaosTok(t *testing.T) (base, tok string) {
	t.Helper()
	base, secret = os.Getenv("LIVE_API_URL"), os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET not set")
	}
	return base, secret
}

var (
	base   string
	secret string
)

func postEv(t *testing.T, base, tok, org, app, env, cat, eid string) int {
	t.Helper()
	ev := map[string]any{
		"event_id": eid, "organization_id": org, "application_id": app, "environment": env,
		"service": "chaos", "severity": "INFO", "event_type": "chaos.ping",
		"message": "chaos", "occurred_at": time.Now().UTC().Format(time.RFC3339Nano),
	}
	b, _ := json.Marshal(ev)
	req, _ := http.NewRequest("POST", base+"/v1/"+cat+"/events", bytes.NewReader(b))
	if cat == "log" {
		req, _ = http.NewRequest("POST", base+"/v1/logs", bytes.NewReader(b))
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestDuplicateSuppression(t *testing.T) {
	base, secret := chaosTok(t)
	fx := &auth.TestFixture{Secret: secret}
	tok := fx.MintToken(auth.MintParams{Sub: "chaos", Exp: time.Now().Add(time.Hour),
		Permissions: []string{"logging:audit:write", "logging:audit:read"},
		Orgs: []string{"org-chaos"}, Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access"})
	eid := "dup-same-id-001"
	if code := postEv(t, base, tok, "org-chaos", "erp", "production", "audit", eid); code != 202 {
		t.Fatalf("first: %d", code)
	}
	if code := postEv(t, base, tok, "org-chaos", "erp", "production", "audit", eid); code != 202 {
		t.Fatalf("retry: %d", code)
	}
	// Both accepted (at-least-once) — exactly one row must exist.
	req, _ := http.NewRequest("GET", base+"/v1/audit/events?organization_id=org-chaos&application_id=erp&limit=50", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var page struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&page)
	seen := 0
	for _, it := range page.Items {
		if it["id"] == eid {
			seen++
		}
	}
	if seen != 1 {
		t.Fatalf("duplicate event_id stored %d times", seen)
	}
}
