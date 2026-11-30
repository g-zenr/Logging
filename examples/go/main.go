package main

// Minimal Go backend integration: SSO token -> audit + log with middleware.
// Secrets via env only (LOGGING_TOKEN etc.). Run: go run ./examples/go
import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/g-zenr/Logging/sdk/go/logging"
)

func main() {
	c := &logging.Client{
		BaseURL: os.Getenv("LOGGING_BASE_URL"),
		Token:   func(ctx context.Context) (string, error) { return os.Getenv("LOGGING_TOKEN"), nil },
		Org: "org001", App: "example-app", Env: "development", Service: "api",
	}
	if c.BaseURL == "" {
		c.BaseURL = "http://localhost:8081"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := c.Info(ctx, "example app started", map[string]any{"version": "0.1.0"}); err != nil {
		fmt.Println("log failed:", err)
		os.Exit(1)
	}
	if err := c.Audit(ctx, logging.Event{
		OccurredAt: time.Now().UTC(), Severity: "INFO", Type: "example.started",
		Message: "example started", ActorID: "u1", ActorType: "user",
		Attributes: map[string]any{"changed_fields": []string{"status"}},
	}); err != nil {
		fmt.Println("audit failed:", err)
		os.Exit(1)
	}
	_ = http.MethodGet
	fmt.Println("EXAMPLE OK")
}
