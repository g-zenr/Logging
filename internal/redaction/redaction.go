// Package redaction recursively redacts sensitive keys before persistence,
// forwarding, export, or diagnostics. Defense in depth — not permission to
// collect unnecessary sensitive data.
package redaction

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

var sensitiveSubstrings = []string{
	"password", "passwd", "pwd", "secret", "token", "authorization",
	"cookie", "set-cookie", "api_key", "apikey", "private_key", "privatekey",
	"refresh_token", "access_token", "client_secret", "db_url", "database_url",
	"connection_string", "credit_card", "card_number", "cvv", "ssn",
	"totp", "otp", "session_token", "auth",
}

var exactSensitive = map[string]bool{
	"authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "api-key": true, "apikey": true,
}

const mask = "[REDACTED]"

type Policy struct {
	ExtraKeys []string
}

func DefaultPolicy() Policy { return Policy{} }

func isSensitive(key string, extra []string) bool {
	k := strings.ToLower(key)
	if exactSensitive[k] {
		return true
	}
	for _, s := range sensitiveSubstrings {
		if strings.Contains(k, s) {
			return true
		}
	}
	for _, e := range extra {
		if strings.Contains(k, strings.ToLower(e)) {
			return true
		}
	}
	return false
}

// SanitizeMap redacts in place (copy-on-write for nested maps/slices).
func SanitizeMap(m map[string]any, p Policy) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSensitive(k, p.ExtraKeys) {
			out[k] = mask
			continue
		}
		out[k] = sanitizeValue(k, v, p)
	}
	return out
}

func sanitizeValue(key string, v any, p Policy) any {
	switch t := v.(type) {
	case map[string]any:
		return SanitizeMap(t, p)
	case []any:
		o := make([]any, len(t))
		for i, e := range t {
			o[i] = sanitizeValue(key, e, p)
		}
		return o
	case string:
		return sanitizeString(key, t)
	default:
		return v
	}
}

func sanitizeString(key, s string) any {
	if looksLikeJWT(s) || looksLikeDBURL(s) {
		return mask
	}
	return stripControls(s)
}

func looksLikeJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	for _, seg := range parts {
		if _, err := base64.RawURLEncoding.DecodeString(seg); err != nil {
			// try padded variant
			if _, err2 := base64.URLEncoding.DecodeString(seg); err2 != nil {
				return false
			}
		}
	}
	return len(s) > 32
}

func looksLikeDBURL(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "://") && (strings.Contains(l, "postgres") || strings.Contains(l, "mysql") || strings.Contains(l, "@"))
}

// stripControls removes unsafe control chars (log injection defense).
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		if !utf8.ValidRune(r) {
			return -1
		}
		return r
	}, s)
}

// SanitizeHeaders redacts sensitive HTTP headers.
func SanitizeHeaders(h map[string]string, p Policy) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		if isSensitive(k, p.ExtraKeys) {
			out[k] = mask
		} else {
			out[k] = stripControls(v)
		}
	}
	return out
}
