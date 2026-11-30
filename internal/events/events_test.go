package events_test

import (
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/events"
)

func valid() *events.Envelope {
	return &events.Envelope{
		OccurredAt: time.Now().UTC(), OrganizationID: "org1", ApplicationID: "erp",
		Environment: "production", Service: "payroll", Category: "audit",
		Severity: "INFO", EventType: "payroll.approved", Message: "ok",
	}
}

func TestValidEnvelope(t *testing.T) {
	e := valid()
	if err := e.Validate(); err != nil {
		t.Fatalf("valid rejected: %v", err)
	}
	if e.EventID == "" || e.SchemaVersion != "1.0" {
		t.Fatal("defaults not set")
	}
}

func TestBadCategory(t *testing.T) {
	e := valid()
	e.Category = "nonsense"
	if err := e.Validate(); err == nil {
		t.Fatal("bad category accepted")
	}
}

func TestFutureRejected(t *testing.T) {
	e := valid()
	e.OccurredAt = time.Now().Add(time.Hour)
	if err := e.Validate(); err == nil {
		t.Fatal("future timestamp accepted")
	}
}

func TestOversizeRejected(t *testing.T) {
	e := valid()
	e.Message = string(make([]byte, 9000))
	if err := e.Validate(); err == nil {
		t.Fatal("oversize message accepted")
	}
}
