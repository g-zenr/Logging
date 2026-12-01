package httpapi

import (
	"net/http"
	"strings"

	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/authorization"
	"github.com/g-zenr/Logging/internal/httperr"
	"github.com/g-zenr/Logging/internal/namespace"
)

// Backend-compatible proxy roots for Grafana (OAuth token forwarding).
// Scope derives from the verified token (first org/app/env) with optional
// subset overrides via query params. Only read paths are allowlisted;
// admin/mutation endpoints are never proxied.
func (s *Server) proxyLoki(w http.ResponseWriter, r *http.Request) {
	tenant, ok := s.proxyScope(w, r, auth.PermLogsRead)
	if !ok {
		return
	}
	up := strings.TrimPrefix(r.URL.Path, "/proxy/loki")
	if !lokiReadAllowed(up, r) {
		httperr.Forbidden(w, r, "endpoint not exposed")
		return
	}
	forwardScoped(s, w, withStrippedPath(r, up), s.Cfg.LokiURL, up, tenant, auth.PermLogsRead)
}

func (s *Server) proxyTempo(w http.ResponseWriter, r *http.Request) {
	tenant, ok := s.proxyScope(w, r, auth.PermTracesRead)
	if !ok {
		return
	}
	up := strings.TrimPrefix(r.URL.Path, "/proxy/tempo")
	if !tempoReadAllowed(up) {
		httperr.Forbidden(w, r, "endpoint not exposed")
		return
	}
	forwardScoped(s, w, withStrippedPath(r, up), s.Cfg.TempoURL, up, tenant, auth.PermTracesRead)
}

func (s *Server) proxyMimir(w http.ResponseWriter, r *http.Request) {
	tenant, ok := s.proxyScope(w, r, auth.PermMetricsRead)
	if !ok {
		return
	}
	up := "/prometheus" + strings.TrimPrefix(r.URL.Path, "/proxy/mimir")
	if !mimirReadAllowed(up) {
		httperr.Forbidden(w, r, "endpoint not exposed")
		return
	}
	forwardScoped(s, w, withStrippedPath(r, up), s.Cfg.MimirURL, up, tenant, auth.PermMetricsRead)
}

// proxyScope enforces read permission + org/app/env scope, returning the
// authoritative tenant. Overrides must be subsets of token grants.
func (s *Server) proxyScope(w http.ResponseWriter, r *http.Request, perm string) (string, bool) {
	org, app, env := scopeFromQuery(r)
	cl, _ := auth.FromContext(r.Context())
	if org == "" && len(cl.Orgs) > 0 {
		org = cl.Orgs[0]
	}
	if app == "" && len(cl.Apps) > 0 {
		app = cl.Apps[0]
	}
	if env == "" && len(cl.Envs) > 0 {
		env = cl.Envs[0]
	}
	if _, err := authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r)); err != nil || org == "" || app == "" {
		httperr.Forbidden(w, r, "denied")
		return "", false
	}
	return namespace.Scope{OrganizationID: org, ApplicationID: app, Environment: env}.TenantID(), true
}

func withStrippedPath(r *http.Request, _ string) *http.Request { return r }

func lokiReadAllowed(p string, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return false
	}
	allow := []string{
		"/loki/api/v1/query", "/loki/api/v1/query_range",
		"/loki/api/v1/labels", "/loki/api/v1/label/",
		"/loki/api/v1/series", "/loki/api/v1/index/stats", "/loki/api/v1/patterns",
		"/ready", "/metrics",
	}
	for _, a := range allow {
		if p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

func tempoReadAllowed(p string) bool {
	allow := []string{"/api/search", "/api/traces/", "/api/v2/search/", "/ready"}
	for _, a := range allow {
		if strings.HasPrefix(p, a) {
			return true
		}
	}
	return false
}

func mimirReadAllowed(p string) bool {
	allow := []string{
		"/prometheus/api/v1/query", "/prometheus/api/v1/query_range",
		"/prometheus/api/v1/labels", "/prometheus/api/v1/label/",
		"/prometheus/api/v1/series", "/prometheus/api/v1/metadata",
		"/ready",
	}
	for _, a := range allow {
		if p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}
