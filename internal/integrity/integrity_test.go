package integrity_test

import (
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/integrity"
)

func TestChainLinks(t *testing.T) {
	base := integrity.Record{EventID: "e1", OccurredAt: time.Now().UTC(), Org: "o", App: "a", Env: "production", Category: "audit", EventType: "t", Message: "m"}
	h1 := integrity.Hash(base)
	base2 := base
	base2.EventID = "e2"
	base2.PrevHash = h1
	h2 := integrity.Hash(base2)
	if h1 == h2 {
		t.Fatal("chain did not advance")
	}
	// Tamper detection: changed message changes hash.
	tampered := base2
	tampered.Message = "evil"
	if integrity.Hash(tampered) == h2 {
		t.Fatal("tamper not detected")
	}
}
