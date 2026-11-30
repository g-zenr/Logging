package logging_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/g-zenr/Logging/sdk/go/logging"
)

func TestClientSendsAuthAndEnvelope(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.WriteHeader(202)
	}))
	defer srv.Close()
	c := &logging.Client{
		BaseURL: srv.URL,
		Token:   func(ctx context.Context) (string, error) { return "tok123", nil },
		Org: "org1", App: "erp", Env: "production", Service: "svc",
	}
	ctx := context.Background()
	if err := c.Info(ctx, "hi", nil); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok123" || gotPath != "/v1/logs" {
		t.Fatalf("auth=%q path=%q", gotAuth, gotPath)
	}
	if err := c.Audit(ctx, logging.Event{OccurredAt: time.Now().UTC(), Type: "t.e"}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/audit/events" {
		t.Fatalf("path=%q", gotPath)
	}
}

func TestClientSurfacesRejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
	}))
	defer srv.Close()
	c := &logging.Client{BaseURL: srv.URL, Token: func(ctx context.Context) (string, error) { return "x", nil }}
	if err := c.Info(context.Background(), "hi", nil); err == nil {
		t.Fatal("expected error on 403")
	}
}
