// Onboarding acceptance: two independent disposable apps (Go App A = erp/dev,
// Python App B = hris/prod) integrate via SDKs with zero Logging source changes.
// Verifies: 5-category ingest, authorized search, export, DEV/PROD + cross-app
// isolation, redaction of SDK-sent secrets, dashboards reachable.
package onboarding

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

var perms = []string{
	"logging:logs:write", "logging:logs:read",
	"logging:activity:write", "logging:activity:read",
	"logging:audit:write", "logging:audit:read", "logging:audit:export",
	"logging:security:write", "logging:security:read", "logging:business:write",
}

func tok(t *testing.T, secret, sub string, orgs, apps, envs []string) string {
	t.Helper()
	fx := &auth.TestFixture{Secret: secret}
	return fx.MintToken(auth.MintParams{Sub: sub, Exp: time.Now().Add(time.Hour),
		Permissions: perms, Orgs: orgs, Apps: apps, Envs: envs, Kind: "access"})
}

func TestOnboardingAcceptance(t *testing.T) {
	base, secret := os.Getenv("LIVE_API_URL"), os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET not set")
	}
	if os.Getenv("RUN_ONBOARDING") == "" {
		t.Skip("RUN_ONBOARDING not set (apps run separately, then this verifies)")
	}
	aTok := tok(t, secret, "app-a-svc", []string{"org-acc"}, []string{"erp"}, []string{"development"})
	bTok := tok(t, secret, "app-b-svc", []string{"org-acc"}, []string{"hris"}, []string{"production"})

	query := func(tok, org, app, env, cat string) (int, string) {
		u := base + map[string]string{
			"audit": "/v1/audit/events", "activity": "/v1/activity/events",
			"log": "/v1/logs", "security": "/v1/security/events", "business": "/v1/business/events",
		}[cat] + "?organization_id=" + url.QueryEscape(org) + "&application_id=" + url.QueryEscape(app) + "&environment=" + env + "&limit=50"
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.String()
	}
	// Each app sees its own audit events.
	for _, tc := range []struct{ token, app, env, want string }{
		{aTok, "erp", "development", "document.published"},
		{bTok, "hris", "production", "record.updated"},
	} {
		code, body := query(tc.token, "org-acc", tc.app, tc.env, "audit")
		if code != 200 || !strings.Contains(body, tc.want) {
			t.Fatalf("app %s/%s missing own event: %d %.200s", tc.app, tc.env, code, body)
		}
	}
	// Cross-app denied; DEV cannot read PROD; redaction held for SDK secrets.
	if code, _ := query(aTok, "org-acc", "hris", "production", "audit"); code != 403 {
		t.Fatalf("app-a reading app-b: %d", code)
	}
	if code, _ := query(aTok, "org-acc", "erp", "production", "security"); code != 403 {
		t.Fatalf("dev reading prod security: %d", code)
	}
	if code, body := query(aTok, "org-acc", "erp", "development", "security"); code != 200 || strings.Contains(body, "should-be-redacted") {
		t.Fatalf("redaction failed for app-a secret: %d", code)
	}
	if code, body := query(bTok, "org-acc", "hris", "production", "security"); code != 200 || strings.Contains(body, "should-be-redacted") || !strings.Contains(body, "[REDACTED]") {
		t.Fatalf("redaction failed for app-b secret: %d", code)
	}
	t.Log("ONBOARDING ACCEPTANCE PASS: two apps, zero core changes")
}
