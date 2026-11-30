// Package events defines the canonical versioned event envelope shared by
// audit, activity, security, business and operational log ingestion.
package events

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/g-zenr/Logging/internal/namespace"
)

const SchemaVersion = "1.0"

var validCategories = map[string]bool{
	"log": true, "activity": true, "audit": true,
	"security": true, "business": true,
}

var validSeverities = map[string]bool{
	"TRACE": true, "DEBUG": true, "INFO": true,
	"WARN": true, "ERROR": true, "FATAL": true,
}

var validOutcomes = map[string]bool{
	"success": true, "failure": true, "denied": true, "unknown": true, "": true,
}

type Actor struct {
	ID   string `json:"id"`
	Type string `json:"type"` // user | service | system
}

type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// Envelope is the canonical event. Server fills authoritative fields.
type Envelope struct {
	SchemaVersion string `json:"schema_version"`
	EventID       string `json:"event_id"`
	OccurredAt    time.Time `json:"occurred_at"`

	OrganizationID string `json:"organization_id"`
	ApplicationID  string `json:"application_id"`
	Environment    string `json:"environment"`
	Service        string `json:"service,omitempty"`
	Instance       string `json:"instance,omitempty"`
	Deployment     string `json:"deployment_id,omitempty"`
	ProducerID     string `json:"producer_id,omitempty"`

	Category string `json:"category"`
	Severity string `json:"severity"`
	EventType string `json:"event_type"`
	Message   string `json:"message"`

	Actor    *Actor    `json:"actor,omitempty"`
	Resource *Resource `json:"resource,omitempty"`
	Outcome  string    `json:"outcome,omitempty"`

	CorrelationID string `json:"correlation_id,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
	TraceID       string `json:"trace_id,omitempty"`
	SpanID        string `json:"span_id,omitempty"`

	Attributes map[string]any `json:"attributes,omitempty"`

	// Server-authoritative:
	IngestedAt       time.Time `json:"ingested_at,omitempty"`
	VerifiedProducer string    `json:"verified_producer,omitempty"`
	IntegrityHash    string    `json:"integrity_hash,omitempty"`
}

func (e *Envelope) Scope() namespace.Scope {
	return namespace.Scope{
		OrganizationID: e.OrganizationID,
		ApplicationID:  e.ApplicationID,
		Environment:    e.Environment,
		Service:        e.Service,
		Instance:       e.Instance,
		Deployment:     e.Deployment,
		Producer:       e.ProducerID,
	}
}

// Validate enforces schema version, categories, identifiers, sizes.
func (e *Envelope) Validate() error {
	if e.SchemaVersion != "" && e.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %q", e.SchemaVersion)
	}
	if e.SchemaVersion == "" {
		e.SchemaVersion = SchemaVersion
	}
	if !validCategories[strings.ToLower(e.Category)] {
		return fmt.Errorf("invalid category %q", e.Category)
	}
	e.Category = strings.ToLower(e.Category)
	if e.Severity != "" {
		e.Severity = strings.ToUpper(e.Severity)
		if !validSeverities[e.Severity] {
			return fmt.Errorf("invalid severity %q", e.Severity)
		}
	} else {
		e.Severity = "INFO"
	}
	if e.OccurredAt.IsZero() {
		return errors.New("occurred_at is required")
	}
	if e.OccurredAt.After(time.Now().Add(5 * time.Minute)) {
		return errors.New("occurred_at is in the future")
	}
	if err := namespace.ValidateID("organization_id", e.OrganizationID, true); err != nil {
		return err
	}
	if err := namespace.ValidateID("application_id", e.ApplicationID, true); err != nil {
		return err
	}
	if namespace.NormalizeEnv(e.Environment) == "" {
		return errors.New("environment is required")
	}
	if e.EventID == "" {
		e.EventID = uuid.NewString()
	} else if _, err := uuid.Parse(e.EventID); err != nil {
		// Allow stable non-UUID idempotency keys? No: normalize to UUID required
		// for critical dedup. Keep strict but bounded length fallback.
		if len(e.EventID) > 128 {
			return errors.New("event_id too long")
		}
	}
	if e.EventType == "" {
		return errors.New("event_type is required")
	}
	if len(e.EventType) > 128 {
		return errors.New("event_type too long")
	}
	if len(e.Message) > 8192 {
		return errors.New("message too long (max 8192)")
	}
	if e.Actor != nil {
		if e.Actor.Type != "" && e.Actor.Type != "user" && e.Actor.Type != "service" && e.Actor.Type != "system" {
			return fmt.Errorf("invalid actor.type %q", e.Actor.Type)
		}
		if len(e.Actor.ID) > 256 {
			return errors.New("actor.id too long")
		}
	}
	if o := strings.ToLower(e.Outcome); !validOutcomes[o] {
		return fmt.Errorf("invalid outcome %q", e.Outcome)
	}
	if e.Attributes != nil {
		b := 0
		for k, v := range e.Attributes {
			b += len(k)
			if s, ok := v.(string); ok {
				b += len(s)
			}
		}
		if b > 32*1024 {
			return errors.New("attributes too large (max 32KiB)")
		}
	}
	return nil
}

// Batch limits.
const (
	MaxBatchSize   = 500
	MaxBodyBytes   = 1 << 20 // 1 MiB per request
	MaxMessageSize = 8192
)

