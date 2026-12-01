package httpapi

import (
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/go-chi/chi/v5"
	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/authorization"
	"github.com/g-zenr/Logging/internal/httperr"
	"github.com/g-zenr/Logging/internal/namespace"
)

// Scoped telemetry query proxies. Each request is authorized against
// org/app/env from the verified token, then forwarded to the backend with
// the authoritative tenant header. Backends are never exposed directly.
func (s *Server) lokiQuery(w http.ResponseWriter, r *http.Request) {
	org, app, env := scopeFromQuery(r)
	cl, err := authorization.Enforce(r.Context(), auth.PermLogsRead, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r))
	if err != nil || org == "" || app == "" {
		httperr.Forbidden(w, r, "denied")
		return
	}
	_ = cl
	tenant := namespace.Scope{OrganizationID: org, ApplicationID: app, Environment: env}.TenantID()
	forwardScoped(s, w, r, s.Cfg.LokiURL, "/loki/api/v1/query_range", tenant, auth.PermLogsRead)
}

func (s *Server) tempoTrace(w http.ResponseWriter, r *http.Request) {
	org, app, env := scopeFromQuery(r)
	if _, err := authorization.Enforce(r.Context(), auth.PermTracesRead, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r)); err != nil || org == "" || app == "" {
		httperr.Forbidden(w, r, "denied")
		return
	}
	tenant := namespace.Scope{OrganizationID: org, ApplicationID: app, Environment: env}.TenantID()
	forwardScoped(s, w, r, s.Cfg.TempoURL, "/api/traces/"+chi.URLParam(r, "traceID"), tenant, auth.PermTracesRead)
}

func (s *Server) mimirQuery(w http.ResponseWriter, r *http.Request) {
	org, app, env := scopeFromQuery(r)
	if _, err := authorization.Enforce(r.Context(), auth.PermMetricsRead, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r)); err != nil || org == "" || app == "" {
		httperr.Forbidden(w, r, "denied")
		return
	}
	tenant := namespace.Scope{OrganizationID: org, ApplicationID: app, Environment: env}.TenantID()
	forwardScoped(s, w, r, s.Cfg.MimirURL, "/prometheus/api/v1/query", tenant, auth.PermMetricsRead)
}

// forwardScoped proxies a scoped read to a telemetry backend with the
// authoritative tenant header. Bearer tokens are never forwarded.
func forwardScoped(s *Server, w http.ResponseWriter, r *http.Request, target, path, tenant, _ string) {
	if target == "" {
		httperr.Write(w, r, http.StatusBadGateway, "telemetry backend unconfigured", "")
		return
	}
	tu, err := url.Parse(target)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = tu.Scheme
			req.URL.Host = tu.Host
			req.URL.Path = path
			req.URL.RawQuery = r.URL.Query().Encode()
			req.Host = tu.Host
			req.Header = r.Header.Clone()
			req.Header.Del("Authorization")
			req.Header.Del("X-Scope-Orgid")
			req.Header.Del("X-Scope-OrgID")
			req.Header.Set("X-Scope-OrgID", tenant)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.rejected.WithLabelValues("telemetry-backend-down").Inc()
			httperr.Write(w, r, http.StatusBadGateway, "telemetry backend unavailable", err.Error())
		},
	}
	proxy.ServeHTTP(w, r)
}
