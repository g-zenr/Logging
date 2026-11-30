// Package auth defines the authentication interface and verified claims.
// Sole identity authority is the SSO (Supabase Auth). Logging validates
// access tokens only; ID tokens are rejected as API credentials.
package auth

import (
	"context"
	"errors"
	"time"
)

var ErrInvalidToken = errors.New("auth: invalid token")
var ErrForbidden = errors.New("auth: forbidden")

type TokenKind string

const (
	KindAccess TokenKind = "access"
	KindID     TokenKind = "id"
	KindSvc    TokenKind = "service"
)

// Claims is the normalized verified identity.
type Claims struct {
	Subject   string
	Issuer    string
	Audience  []string
	ExpiresAt time.Time
	IssuedAt  time.Time
	NotBefore time.Time
	ClientID  string // azp / client binding
	ActorType string // "user" | "service"
	Email     string
	// Scopes granted by SSO policy (org/app/env/permission tuples live in sso package).
	Permissions []string
	Orgs        []string
	Apps        []string
	Envs        []string
	TokenKind   TokenKind
}

// Validator validates raw bearer tokens into Claims.
type Validator interface {
	Validate(ctx context.Context, raw string) (Claims, error)
}

// Permission constants (conceptual; aligned with SSO naming conventions).
const (
	PermLogsWrite   = "logging:logs:write"
	PermLogsRead    = "logging:logs:read"
	PermLogsExport  = "logging:logs:export"
	PermActWrite    = "logging:activity:write"
	PermActRead     = "logging:activity:read"
	PermActReadSelf = "logging:activity:read:self"
	PermActExport   = "logging:activity:export"
	PermAuditWrite  = "logging:audit:write"
	PermAuditRead   = "logging:audit:read"
	PermAuditExport = "logging:audit:export"
	PermAuditVerify = "logging:audit:integrity:verify"
	PermSecWrite    = "logging:security:write"
	PermSecRead     = "logging:security:read"
	PermBizWrite    = "logging:business:write"
	PermBizRead     = "logging:business:read"
	PermTelWrite    = "logging:telemetry:write"
	PermMetricsRead = "logging:metrics:read"
	PermTracesRead  = "logging:traces:read"
	PermAdmin       = "logging:admin"
)

func (c Claims) HasPermission(p string) bool {
	for _, v := range c.Permissions {
		if v == p || v == PermAdmin {
			return true
		}
	}
	return false
}

func (c Claims) InOrg(org string) bool {
	for _, o := range c.Orgs {
		if o == org || o == "*" {
			return true
		}
	}
	return false
}

type ctxKey struct{}

func WithClaims(ctx context.Context, c Claims) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

func FromContext(ctx context.Context) (Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(Claims)
	return c, ok
}
