// Package logging is the Go SDK for the Logging platform.
// Never embed credentials; pass short-lived SSO access tokens per call or client.
package logging

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
)

// Client talks to the Logging gateway.
type Client struct {
	BaseURL    string
	Token      func(ctx context.Context) (string, error)
	HTTP       *http.Client
	Org        string
	App        string
	Env        string
	Service    string
	BatchLimit int
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 10 * time.Second}
}

// Event is a minimal envelope; server fills authoritative fields.
type Event struct {
	EventID       string         `json:"event_id,omitempty"`
	OccurredAt    time.Time      `json:"occurred_at"`
	Org           string         `json:"organization_id"`
	App           string         `json:"application_id"`
	Env           string         `json:"environment"`
	Service       string         `json:"service,omitempty"`
	Severity      string         `json:"severity,omitempty"`
	Type          string         `json:"event_type"`
	Message       string         `json:"message,omitempty"`
	ActorID       string         `json:"actor_id,omitempty"`
	ActorType     string         `json:"actor_type,omitempty"`
	CorrelationID string         `json:"correlation_id,omitempty"`
	Attributes    map[string]any `json:"attributes,omitempty"`
}

func (c *Client) post(ctx context.Context, path string, body any) error {
	tok, err := c.Token(ctx)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != 207 {
		return fmt.Errorf("logging: unexpected status %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) base(e Event) map[string]any {
	if e.EventID == "" {
		e.EventID = uuid.NewString()
	}
	if e.Org == "" {
		e.Org = c.Org
	}
	if e.App == "" {
		e.App = c.App
	}
	if e.Env == "" {
		e.Env = c.Env
	}
	if e.Service == "" {
		e.Service = c.Service
	}
	m := map[string]any{
		"event_id": e.EventID, "occurred_at": e.OccurredAt.UTC().Format(time.RFC3339Nano),
		"organization_id": e.Org, "application_id": e.App, "environment": e.Env,
		"service": e.Service, "severity": e.Severity, "event_type": e.Type, "message": e.Message,
		"correlation_id": e.CorrelationID, "attributes": e.Attributes,
	}
	if e.ActorID != "" {
		m["actor"] = map[string]any{"id": e.ActorID, "type": e.ActorType}
	}
	return m
}

// Debug/Info/Warn/Error log operational messages.
func (c *Client) log(ctx context.Context, sev string, msg string, attrs map[string]any) error {
	return c.post(ctx, "/v1/logs", c.base(Event{OccurredAt: time.Now().UTC(), Severity: sev, Type: "log.message", Message: msg, Attributes: attrs}))
}

// Debug logs at DEBUG severity.
func (c *Client) Debug(ctx context.Context, msg string, attrs map[string]any) error {
	return c.log(ctx, "DEBUG", msg, attrs)
}

// Info logs at INFO severity.
func (c *Client) Info(ctx context.Context, msg string, attrs map[string]any) error {
	return c.log(ctx, "INFO", msg, attrs)
}

// Warn logs at WARN severity.
func (c *Client) Warn(ctx context.Context, msg string, attrs map[string]any) error {
	return c.log(ctx, "WARN", msg, attrs)
}

// Error logs at ERROR severity.
func (c *Client) Error(ctx context.Context, msg string, attrs map[string]any) error {
	return c.log(ctx, "ERROR", msg, attrs)
}

// Audit records an audit event (stable event ID for idempotency).
func (c *Client) Audit(ctx context.Context, e Event) error {
	return c.post(ctx, "/v1/audit/events", c.base(e))
}

// Activity records a user activity event.
func (c *Client) Activity(ctx context.Context, e Event) error {
	return c.post(ctx, "/v1/activity/events", c.base(e))
}

// Security records a security event.
func (c *Client) Security(ctx context.Context, e Event) error {
	return c.post(ctx, "/v1/security/events", c.base(e))
}

// Business records a domain business event.
func (c *Client) Business(ctx context.Context, e Event) error {
	return c.post(ctx, "/v1/business/events", c.base(e))
}

// Flush is a no-op for the direct client (no local buffering); kept for API parity.
func (c *Client) Flush(_ context.Context) error { return nil }

// Close releases resources; kept for API parity.
func (c *Client) Close() error { return nil }
