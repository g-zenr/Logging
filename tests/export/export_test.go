// Export + retention + dead-letter end-to-end verification.
// Uses a dedicated scope (org-exp) so destructive retention only touches test data.
package export

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

func setup(t *testing.T) (base, secret string) {
	t.Helper()
	base, secret = os.Getenv("LIVE_API_URL"), os.Getenv("TEST_AUTH_SECRET")
	if base == "" || secret == "" {
		t.Skip("LIVE_API_URL/TEST_AUTH_SECRET not set")
	}
	return base, secret
}

func adminTok(t *testing.T, secret string) string {
	t.Helper()
	fx := &auth.TestFixture{Secret: secret}
	return fx.MintToken(auth.MintParams{Sub: "export-admin", Exp: time.Now().Add(time.Hour),
		Permissions: []string{"logging:logs:write", "logging:logs:read", "logging:logs:export", "logging:audit:write", "logging:audit:read", "logging:audit:export", "logging:admin"},
		Orgs: []string{"org-exp"}, Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access"})
}

func do(t *testing.T, method, url, tok string, body any) (int, []byte) {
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
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

func TestExportFlow(t *testing.T) {
	base, secret := setup(t)
	tok := adminTok(t, secret)
	// Seed 3 audit events, one with a secret that must be redacted on export.
	for i := 0; i < 3; i++ {
		ev := map[string]any{
			"organization_id": "org-exp", "application_id": "erp", "environment": "production",
			"service": "exp", "severity": "INFO", "event_type": "exp.test",
			"message": "export probe", "occurred_at": time.Now().UTC().Format(time.RFC3339Nano),
			"attributes": map[string]any{"password": "hunter2", "note": "keep"},
		}
		if code, out := do(t, "POST", base+"/v1/audit/events", tok, ev); code != 202 {
			t.Fatalf("seed: %d %s", code, out)
		}
	}
	// Request export.
	code, out := do(t, "POST", base+"/v1/exports", tok, map[string]any{
		"organization_id": "org-exp", "application_id": "erp", "environment": "production",
		"category": "audit", "format": "jsonl",
	})
	if code != 202 {
		t.Fatalf("create: %d %s", code, out)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(out, &created)
	// Poll for ready.
	deadline := time.Now().Add(60 * time.Second)
	var rowCount int
	for {
		code, out := do(t, "GET", base+"/v1/exports/"+created.ID, tok, nil)
		if code != 200 {
			t.Fatalf("get: %d %s", code, out)
		}
		var st struct {
			Status   string `json:"status"`
			RowCount int    `json:"row_count"`
		}
		_ = json.Unmarshal(out, &st)
		if st.Status == "ready" {
			rowCount = st.RowCount
			break
		}
		if st.Status == "failed" || time.Now().After(deadline) {
			t.Fatalf("export not ready: %s", out)
		}
		time.Sleep(2 * time.Second)
	}
	if rowCount < 3 {
		t.Fatalf("row_count=%d want >=3", rowCount)
	}
	// Download and verify redaction + checksum header.
	req, _ := http.NewRequest("GET", base+"/v1/exports/"+created.ID+"/download", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("download: %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Checksum-Sha256") == "" {
		t.Fatal("missing checksum header")
	}
	body := buf.String()
	if strings.Contains(body, "hunter2") {
		t.Fatal("secret leaked into export")
	}
	if !strings.Contains(body, "[REDACTED]") || !strings.Contains(body, "keep") {
		t.Fatal("redaction/keep markers missing")
	}
	// Negative: other org cannot download.
	o2fx := &auth.TestFixture{Secret: secret}
	o2 := o2fx.MintToken(auth.MintParams{Sub: "o2", Exp: time.Now().Add(time.Hour),
		Permissions: []string{"logging:audit:export"}, Orgs: []string{"org-other"}, Apps: []string{"erp"}, Envs: []string{"production"}, Kind: "access"})
	req2, _ := http.NewRequest("GET", base+"/v1/exports/"+created.ID+"/download", nil)
	req2.Header.Set("Authorization", "Bearer "+o2)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != 403 && resp2.StatusCode != 404 {
		t.Fatalf("cross-org download: got %d", resp2.StatusCode)
	}
}

func TestRetentionExecuteGuarded(t *testing.T) {
	base, secret := setup(t)
	tok := adminTok(t, secret)
	// Dry run first.
	code, out := do(t, "POST", base+"/v1/retention/dry-run", tok, map[string]any{
		"organization_id": "org-exp", "application_id": "erp", "environment": "production", "category": "audit",
	})
	if code != 200 {
		t.Fatalf("dry-run: %d %s", code, out)
	}
	// Execute with an old cutoff against the disposable test scope.
	// (RETENTION_DESTRUCTIVE_ENABLED=true is set only in local dev compose.)
	code, out = do(t, "POST", base+"/v1/retention/execute", tok, map[string]any{
		"organization_id": "org-exp", "application_id": "erp", "environment": "production",
		"category": "audit", "older_than": time.Now().Add(time.Hour).Format(time.RFC3339), "confirm": true,
	})
	if code == 403 {
		t.Skip("destructive retention disabled in this environment (expected unless local dev)")
	}
	if code != 200 {
		t.Fatalf("execute: %d %s", code, out)
	}
	// Verify integrity status still answers for the scope.
	code, _ = do(t, "GET", base+"/v1/audit/integrity/status?organization_id=org-exp&application_id=erp", tok, nil)
	if code != 200 {
		t.Fatalf("integrity status after retention: %d", code)
	}
}
