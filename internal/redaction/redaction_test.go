package redaction_test

import (
	"strings"
	"testing"

	"github.com/g-zenr/Logging/internal/redaction"
)

func TestRedactsSensitiveKeys(t *testing.T) {
	in := map[string]any{
		"message":      "ok",
		"password":     "hunter2",
		"access_token": "jwt.here",
		"nested":       map[string]any{"API_KEY": "abc", "safe": "keep"},
		"list":         []any{map[string]any{"cookie": "c=1", "v": "x"}},
		"db_url":       "postgres://u:p@host/db",
	}
	out := redaction.SanitizeMap(in, redaction.DefaultPolicy())
	if out["password"] != "[REDACTED]" || out["access_token"] != "[REDACTED]" {
		t.Fatalf("top-level redaction failed: %v", out)
	}
	nested := out["nested"].(map[string]any)
	if nested["API_KEY"] != "[REDACTED]" || nested["safe"] != "keep" {
		t.Fatalf("nested redaction failed: %v", nested)
	}
	if out["db_url"] != "[REDACTED]" {
		t.Fatalf("db url not redacted: %v", out["db_url"])
	}
}

func TestStripsControlChars(t *testing.T) {
	out := redaction.SanitizeMap(map[string]any{"message": "a\x00b\nc"}, redaction.DefaultPolicy())
	if strings.Contains(out["message"].(string), "\x00") {
		t.Fatal("control chars not stripped")
	}
}
