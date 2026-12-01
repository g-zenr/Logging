// Sample App A (Go): full onboarding loop using the Logging Go SDK.
// Env: LOGGING_BASE_URL, LOGGING_TOKEN, APP_ID, ORG_ID, ENV_NAME.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/g-zenr/Logging/sdk/go/logging"
)

func must(err error, what string) {
	if err != nil {
		fmt.Println("FAIL", what, err)
		os.Exit(1)
	}
}

func main() {
	base, token, app, org, env := os.Getenv("LOGGING_BASE_URL"), os.Getenv("LOGGING_TOKEN"), os.Getenv("APP_ID"), os.Getenv("ORG_ID"), os.Getenv("ENV_NAME")
	if base == "" || token == "" || app == "" {
		fmt.Println("LOGGING_BASE_URL/LOGGING_TOKEN/APP_ID required")
		os.Exit(2)
	}
	c := &logging.Client{BaseURL: base, Token: func(ctx context.Context) (string, error) { return token, nil }, Org: org, App: app, Env: env, Service: "app-a"}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	now := time.Now().UTC()
	must(c.Info(ctx, "app-a started", map[string]any{"version": "1.0"}), "info")
	must(c.Activity(ctx, logging.Event{OccurredAt: now, Severity: "INFO", Type: "page.viewed", Message: "home viewed", ActorID: "alice", ActorType: "user"}), "activity")
	must(c.Audit(ctx, logging.Event{OccurredAt: now, Severity: "INFO", Type: "document.published", Message: "doc published", ActorID: "alice", ActorType: "user", Attributes: map[string]any{"resource_type": "document", "resource_id": "doc-a1"}}), "audit")
	must(c.Security(ctx, logging.Event{OccurredAt: now, Severity: "WARN", Type: "auth.failed", Message: "bad password", ActorID: "mallory", ActorType: "user", Attributes: map[string]any{"password": "should-be-redacted"}}), "security")
	must(c.Business(ctx, logging.Event{OccurredAt: now, Severity: "INFO", Type: "order.created", Message: "order created", Attributes: map[string]any{"order_id": "ord-a1"}}), "business")
	must(c.Flush(ctx), "flush")
	fmt.Println("APP-A OK", app, env)
}
