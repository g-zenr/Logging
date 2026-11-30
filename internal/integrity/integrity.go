// Package integrity provides tamper-evident hash chains per scope+category.
// SHA-256 over canonical serialization; checkpoints anchor the head.
package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

type Record struct {
	EventID   string
	OccurredAt time.Time
	Org, App, Env, Category, EventType string
	ActorID, ResourceType, ResourceID, Outcome string
	Message string
	Attrs   map[string]any
	PrevHash string
}

// Canonical serializes deterministically (sorted attr keys).
func Canonical(r Record) string {
	attrKeys := make([]string, 0, len(r.Attrs))
	for k := range r.Attrs {
		attrKeys = append(attrKeys, k)
	}
	sort.Strings(attrKeys)
	am, _ := json.Marshal(r.Attrs)
	return fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s",
		r.EventID, r.OccurredAt.UTC().Format(time.RFC3339Nano),
		r.Org, r.App, r.Env, r.Category, r.EventType,
		r.ActorID, r.ResourceType, r.ResourceID, r.Outcome, r.Message,
		string(am), r.PrevHash)
}

func Hash(r Record) string {
	h := sha256.Sum256([]byte(Canonical(r)))
	return hex.EncodeToString(h[:])
}

func ScopeStream(org, app, env, category string) string {
	return fmt.Sprintf("%s|%s|%s|%s", org, app, env, category)
}
