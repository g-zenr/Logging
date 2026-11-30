package quotas_test

import (
	"testing"

	"github.com/g-zenr/Logging/internal/quotas"
)

func TestBurstThenLimit(t *testing.T) {
	l := quotas.New(1, 3)
	allowed := 0
	for i := 0; i < 5; i++ {
		if l.Allow("app1/prod") {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("expected burst of 3, got %d", allowed)
	}
}

func TestFairnessAcrossApps(t *testing.T) {
	l := quotas.New(1, 1)
	if !l.Allow("a") || !l.Allow("b") {
		t.Fatal("independent buckets should each allow burst")
	}
	if l.Allow("a") {
		t.Fatal("second immediate request should be limited")
	}
}
