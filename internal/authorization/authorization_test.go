package authorization_test

import (
	"context"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/authorization"
)

func ctxWith(cl auth.Claims) context.Context {
	return auth.WithClaims(context.Background(), cl)
}

func baseClaims() auth.Claims {
	return auth.Claims{
		Subject: "u1", ExpiresAt: time.Now().Add(time.Hour),
		Permissions: []string{"logging:audit:read"},
		Orgs:        []string{"org1"}, Apps: []string{"erp"}, Envs: []string{"production"},
	}
}

func TestCrossAppDenied(t *testing.T) {
	_, err := authorization.Enforce(ctxWith(baseClaims()), "logging:audit:read",
		authorization.ScopeRequest{Org: "org1", App: "hris", Env: "production"}, "", nil, "")
	if err == nil {
		t.Fatal("cross-app access allowed")
	}
}

func TestCrossOrgDenied(t *testing.T) {
	_, err := authorization.Enforce(ctxWith(baseClaims()), "logging:audit:read",
		authorization.ScopeRequest{Org: "org2", App: "erp", Env: "production"}, "", nil, "")
	if err == nil {
		t.Fatal("cross-org access allowed")
	}
}

func TestDevCannotWriteProd(t *testing.T) {
	cl := baseClaims()
	cl.Envs = []string{"development"}
	cl.Permissions = []string{"logging:audit:write"}
	_, err := authorization.Enforce(ctxWith(cl), "logging:audit:write",
		authorization.ScopeRequest{Org: "org1", App: "erp", Env: "production"}, "", nil, "")
	if err == nil {
		t.Fatal("dev credential wrote prod")
	}
}

func TestUnauthenticatedDenied(t *testing.T) {
	_, err := authorization.Enforce(context.Background(), "logging:audit:read",
		authorization.ScopeRequest{Org: "org1", App: "erp"}, "", nil, "")
	if err == nil {
		t.Fatal("anonymous access allowed")
	}
}

func TestSelfActivityAllowed(t *testing.T) {
	cl := baseClaims()
	cl.Permissions = []string{"logging:activity:read:self"}
	_, err := authorization.Enforce(ctxWith(cl), "logging:activity:read",
		authorization.ScopeRequest{Org: "org1", App: "erp", Env: "production"}, "u1", nil, "")
	if err != nil {
		t.Fatalf("self read denied: %v", err)
	}
}
