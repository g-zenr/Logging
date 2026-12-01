package sso_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/sso"
)

// SSO unavailability must fail closed (deny), never fail open.
func TestAuthorizeFailClosed(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(500)
	}))
	defer dead.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"effect":"allow"}`))
	}))
	bad.Close() // connection refused
	for name, url := range map[string]string{"http-500": dead.URL, "unreachable": bad.URL} {
		c := sso.NewClient(url)
		dec, err := c.Authorize(t.Context(), "tok", sso.DecisionRequest{TenantID: "o", SubjectID: "u", Action: "a", Resource: "r"})
		if err == nil && dec.Allowed() {
			t.Fatalf("%s: fail-open", name)
		}
		if dec.Allowed() {
			t.Fatalf("%s: allowed on error", name)
		}
	}
	// Garbage/ambiguous effect must deny.
	weird := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"effect":"maybe"}`))
	}))
	defer weird.Close()
	dec, _ := sso.NewClient(weird.URL).Authorize(t.Context(), "tok", sso.DecisionRequest{})
	if dec.Allowed() {
		t.Fatal("ambiguous effect allowed")
	}
}
