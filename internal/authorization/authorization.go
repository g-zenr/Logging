// Package authorization enforces permission + scope. Permission alone never
// grants cross-application access: every decision requires org/app/env match
// against verified identity (or an explicit SSO authorize decision).
package authorization

import (
	"context"
	"errors"

	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/sso"
)

var ErrDenied = errors.New("authorization: denied")

type ScopeRequest struct {
	Org string
	App string
	Env string
}

// Enforce checks: authenticated, has permission, and scope is granted.
// allowedSelf permits actor-scoped reads (activity:read:self) when the actor
// matches the subject even without broad read permission.
func Enforce(ctx context.Context, perm string, sc ScopeRequest, selfActorID string, ssoClient *sso.Client, bearer string) (auth.Claims, error) {
	cl, ok := auth.FromContext(ctx)
	if !ok || cl.Subject == "" {
		return auth.Claims{}, ErrDenied
	}
	if cl.ExpiresAt.IsZero() {
		return auth.Claims{}, ErrDenied
	}
	has := cl.HasPermission(perm)
	if !has && perm == auth.PermActRead && selfActorID != "" && selfActorID == cl.Subject && cl.HasPermission(auth.PermActReadSelf) {
		has = true
	}
	if !has {
		// Optional SSO remote decision (default-deny on error).
		if ssoClient != nil && ssoClient.AuthorizeURL != "" {
			dec, err := ssoClient.Authorize(ctx, bearer, sso.DecisionRequest{
				TenantID: sc.Org, Application: sc.App, SubjectID: cl.Subject,
				Action: perm, Resource: sc.App, ResourceID: sc.Env,
			})
			if err != nil || !dec.Allowed() {
				return auth.Claims{}, ErrDenied
			}
		} else {
			return auth.Claims{}, ErrDenied
		}
	}
	// Scope enforcement: org/app/env must be in identity grants (or "*").
	if sc.Org == "" || sc.App == "" {
		return auth.Claims{}, ErrDenied
	}
	if !inList(cl.Orgs, sc.Org) {
		return auth.Claims{}, ErrDenied
	}
	if !inList(cl.Apps, sc.App) {
		return auth.Claims{}, ErrDenied
	}
	if sc.Env != "" && len(cl.Envs) > 0 && !inList(cl.Envs, sc.Env) {
		return auth.Claims{}, ErrDenied
	}
	return cl, nil
}

func inList(list []string, v string) bool {
	if len(list) == 0 {
		return false
	}
	for _, e := range list {
		if e == v || e == "*" {
			return true
		}
	}
	return false
}
