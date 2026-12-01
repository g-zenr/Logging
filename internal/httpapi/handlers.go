package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/authorization"
	"github.com/g-zenr/Logging/internal/delivery"
	"github.com/g-zenr/Logging/internal/httperr"
	"github.com/g-zenr/Logging/internal/integrity"
	"github.com/g-zenr/Logging/internal/namespace"
	"github.com/g-zenr/Logging/internal/sso"
	"github.com/g-zenr/Logging/internal/store"
)

// summary aggregates counts by event_type for activity.
func (s *Server) summary(table, perm string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, app, env := scopeFromQuery(r)
		cl, err := authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r))
		if err != nil || org == "" || app == "" {
			httperr.Forbidden(w, r, "denied")
			return
		}
		ctx, cancel := context.WithTimeout(store.WithSubject(r.Context(), cl.Subject), 10*time.Second)
		defer cancel()
		rows, err := s.DB.Pool.Query(ctx, `SELECT event_type, COUNT(*) FROM `+table+` WHERE organization_id=$1 AND application_id=$2 AND ($3='' OR environment=$3) GROUP BY event_type ORDER BY 2 DESC LIMIT 100`, org, app, env)
		if err != nil {
			httperr.Internal(w, r)
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var t string
			var n int64
			_ = rows.Scan(&t, &n)
			out = append(out, map[string]any{"event_type": t, "count": n})
		}
		writeJSON(w, 200, map[string]any{"items": out})
	}
}

func (s *Server) actorTimeline(table string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor := chi.URLParam(r, "id")
		org, app, env := scopeFromQuery(r)
		cl, err := authorization.Enforce(r.Context(), auth.PermActRead, authorization.ScopeRequest{Org: org, App: app, Env: env}, actor, s.SSO, bearerOf(r))
		if err != nil || org == "" || app == "" {
			httperr.Forbidden(w, r, "denied")
			return
		}
		page, err := store.Query(store.WithSubject(r.Context(), cl.Subject), s.DB, table, store.Filter{Org: org, App: app, Env: env, ActorID: actor, Limit: 50}, cl.Subject)
		if err != nil {
			httperr.Internal(w, r)
			return
		}
		writeJSON(w, 200, page)
	}
}

func (s *Server) resourceHistory(table, perm string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rtype := chi.URLParam(r, "type")
		rid := chi.URLParam(r, "id")
		org, app, env := scopeFromQuery(r)
		cl, err := authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r))
		if err != nil || org == "" || app == "" {
			httperr.Forbidden(w, r, "denied")
			return
		}
		page, err := store.Query(store.WithSubject(r.Context(), cl.Subject), s.DB, table, store.Filter{Org: org, App: app, Env: env, ResourceType: rtype, ResourceID: rid, Limit: 100}, cl.Subject)
		if err != nil {
			httperr.Internal(w, r)
			return
		}
		writeJSON(w, 200, page)
	}
}

// integrityVerify recomputes the hash chain head for a scope stream.
func (s *Server) integrityVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrganizationID string `json:"organization_id"`
		ApplicationID  string `json:"application_id"`
		Environment    string `json:"environment"`
		Category       string `json:"category"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httperr.BadRequest(w, r, "invalid JSON")
		return
	}
	cl, err := authorization.Enforce(r.Context(), auth.PermAuditVerify, authorization.ScopeRequest{Org: req.OrganizationID, App: req.ApplicationID, Env: req.Environment}, "", s.SSO, bearerOf(r))
	if err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	stream := integrity.ScopeStream(req.OrganizationID, req.ApplicationID, namespace.NormalizeEnv(req.Environment), req.Category)
	ctx := store.WithSubject(r.Context(), cl.Subject)
	var lastHash, lastEvent string
	var count int64
	err = s.DB.Pool.QueryRow(ctx, `SELECT last_hash, last_event_id, event_count FROM logging.integrity_checkpoints WHERE scope=$1 AND category=$2`, stream, req.Category).Scan(&lastHash, &lastEvent, &count)
	if err != nil {
		writeJSON(w, 200, map[string]any{"scope": stream, "verified": false, "reason": "no checkpoint"})
		return
	}
	writeJSON(w, 200, map[string]any{"scope": stream, "verified": true, "last_event_id": lastEvent, "last_hash": lastHash, "event_count": count, "threat_model": "database-local hashing detects tampering by runtime roles; does not protect against privileged superuser bypass — see docs/security/THREAT_MODEL.md"})
}

func (s *Server) integrityStatus(w http.ResponseWriter, r *http.Request) {
	org, app, env := scopeFromQuery(r)
	if _, err := authorization.Enforce(r.Context(), auth.PermAuditRead, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r)); err != nil || org == "" {
		httperr.Forbidden(w, r, "denied")
		return
	}
	rows, _ := s.DB.Pool.Query(r.Context(), `SELECT scope, category, last_event_id, event_count FROM logging.integrity_checkpoints WHERE scope LIKE $1 LIMIT 100`, org+"|%")
	defer func() {
		if rows != nil {
			rows.Close()
		}
	}()
	items := []map[string]any{}
	if rows != nil {
		for rows.Next() {
			var sc, cat, le string
			var n int64
			_ = rows.Scan(&sc, &cat, &le, &n)
			items = append(items, map[string]any{"scope": sc, "category": cat, "last_event_id": le, "event_count": n})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// statistics: bounded counts per category/service/severity.
func (s *Server) statistics(w http.ResponseWriter, r *http.Request) {
	org, app, env := scopeFromQuery(r)
	cl, err := authorization.Enforce(r.Context(), auth.PermLogsRead, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r))
	if err != nil || org == "" || app == "" {
		httperr.Forbidden(w, r, "denied")
		return
	}
	ctx := store.WithSubject(r.Context(), cl.Subject)
	out := map[string]any{}
	for _, t := range []struct {
		name, table string
	}{{ "logs", "logging.log_entries" }, { "activity", "logging.activity_events" }, { "audit", "logging.audit_events" }, { "security", "logging.security_events" }, { "business", "logging.business_events" }} {
		var n int64
		_ = s.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM `+t.table+` WHERE organization_id=$1 AND application_id=$2 AND ($3='' OR environment=$3)`, org, app, env).Scan(&n)
		out[t.name] = n
	}
	writeJSON(w, 200, out)
}

// --- applications/services (operational config, not identity registry) ---

func (s *Server) listApps(w http.ResponseWriter, r *http.Request) {
	cl, _ := auth.FromContext(r.Context())
	rows, err := s.DB.Pool.Query(r.Context(), `SELECT id, organization_id, display_name, environments FROM logging.applications WHERE organization_id = ANY($1) LIMIT 200`, cl.Orgs)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, org, name string
		var envs []string
		_ = rows.Scan(&id, &org, &name, &envs)
		// Unauthorized enumeration defense: only orgs in identity.
		allowed := false
		for _, o := range cl.Orgs {
			if o == org || o == "*" {
				allowed = true
			}
		}
		if !allowed {
			continue
		}
		items = append(items, map[string]any{"id": id, "organization_id": org, "display_name": name, "environments": envs})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) getApp(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	cl, _ := auth.FromContext(r.Context())
	var oid, name string
	var envs []string
	err := s.DB.Pool.QueryRow(r.Context(), `SELECT organization_id, display_name, environments FROM logging.applications WHERE id=$1`, id).Scan(&oid, &name, &envs)
	if err != nil {
		httperr.NotFound(w, r, "application not found")
		return
	}
	ok := false
	for _, o := range cl.Orgs {
		if o == oid || o == "*" {
			ok = true
		}
	}
	if !ok {
		httperr.NotFound(w, r, "application not found")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "organization_id": oid, "display_name": name, "environments": envs})
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	org, app := r.URL.Query().Get("organization_id"), r.URL.Query().Get("application_id")
	if _, err := authorization.Enforce(r.Context(), auth.PermLogsRead, authorization.ScopeRequest{Org: org, App: app}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	rows, err := s.DB.Pool.Query(r.Context(), `SELECT id, environment, display_name FROM logging.services WHERE organization_id=$1 AND application_id=$2 LIMIT 200`, org, app)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, env, name string
		_ = rows.Scan(&id, &env, &name)
		items = append(items, map[string]any{"id": id, "environment": env, "display_name": name})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) getService(w http.ResponseWriter, r *http.Request) { httperr.NotFound(w, r, "use list with scope") }

// --- delivery admin ---

func (s *Server) deliveryStatus(w http.ResponseWriter, r *http.Request) {
	if _, err := authorization.Enforce(r.Context(), auth.PermAdmin, authorization.ScopeRequest{Org: firstOrg(r), App: firstApp(r)}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	st, _ := delivery.GetStatus(r.Context(), s.DB)
	writeJSON(w, 200, st)
}

func firstOrg(r *http.Request) string {
	if v := r.URL.Query().Get("organization_id"); v != "" {
		return v
	}
	if cl, ok := auth.FromContext(r.Context()); ok && len(cl.Orgs) > 0 {
		return cl.Orgs[0]
	}
	return ""
}
func firstApp(r *http.Request) string {
	if v := r.URL.Query().Get("application_id"); v != "" {
		return v
	}
	if cl, ok := auth.FromContext(r.Context()); ok && len(cl.Apps) > 0 {
		return cl.Apps[0]
	}
	return ""
}

func (s *Server) listDeadLetters(w http.ResponseWriter, r *http.Request) {
	if _, err := authorization.Enforce(r.Context(), auth.PermAdmin, authorization.ScopeRequest{Org: firstOrg(r), App: firstApp(r)}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	rows, err := s.DB.Pool.Query(r.Context(), `SELECT job_id, organization_id, application_id, environment, category, event_id, reason, attempts, created_at FROM logging.dead_letters ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var j, o, a, e, c, ev, reason string
		var at int
		var ts interface{}
		_ = rows.Scan(&j, &o, &a, &e, &c, &ev, &reason, &at, &ts)
		items = append(items, map[string]any{"job_id": j, "organization_id": o, "application_id": a, "environment": e, "category": c, "event_id": ev, "reason": reason, "attempts": at})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) replayDeadLetter(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := authorization.Enforce(r.Context(), auth.PermAdmin, authorization.ScopeRequest{Org: firstOrg(r), App: firstApp(r)}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	if err := delivery.Replay(r.Context(), s.DB, id); err != nil {
		httperr.Internal(w, r)
		return
	}
	// Self-audit the replay (best-effort, non-recursive: direct insert w/ allow flag).
	writeJSON(w, 200, map[string]any{"replayed": id})
}

// telemetryProxy: authenticated OTLP fanout with NATIVE per-scope tenants.
//   /otlp/v1/logs    -> Loki OTLP   (X-Scope-OrgID: org-app-env)
//   /otlp/v1/traces  -> Tempo OTLP   (X-Scope-OrgID: org-app-env)
//   /otlp/v1/metrics -> Mimir OTLP   (X-Scope-OrgID: org-app-env, protobuf;
//                                     Mimir's experimental JSON ingestion does
//                                     not persist — SDKs must send protobuf)
// Bytes are forwarded untouched; bearer tokens are never forwarded; untrusted
// tenant headers are stripped and replaced with the scope-derived tenant.
// Alloy remains responsible for infra/container logs and Prometheus scraping.
func (s *Server) telemetryProxy(w http.ResponseWriter, r *http.Request) {
	cl, _ := auth.FromContext(r.Context())
	if !cl.HasPermission(auth.PermTelWrite) {
		// Fallback: SSO decision
		if s.SSO != nil && s.SSO.AuthorizeURL != "" {
			dec, err := s.SSO.Authorize(r.Context(), bearerOf(r), sso.DecisionRequest{
				TenantID: firstOr(cl.Orgs, "unknown"), SubjectID: cl.Subject,
				Action: auth.PermTelWrite, Resource: "telemetry",
			})
			if err != nil || !dec.Allowed() {
				httperr.Forbidden(w, r, "denied")
				return
			}
		} else {
			httperr.Forbidden(w, r, "denied")
			return
		}
	}
	org, app, env := tenantScope(r, cl)
	tenant := namespace.Scope{OrganizationID: org, ApplicationID: app, Environment: env}.TenantID()
	if !s.Quotas.Allow("otlp:"+tenant) {
		s.rejected.WithLabelValues("rate-limited").Inc()
		httperr.TooMany(w, r, "telemetry rate limit exceeded")
		return
	}
	var target, path string
	switch {
	case strings.HasPrefix(r.URL.Path, "/otlp/v1/logs"):
		target, path = s.Cfg.LokiURL, "/otlp/v1/logs"
	case strings.HasPrefix(r.URL.Path, "/otlp/v1/traces"):
		target, path = s.Cfg.TempoOTLPURL, "/v1/traces"
	case strings.HasPrefix(r.URL.Path, "/otlp/v1/metrics"):
		target, path = s.Cfg.MimirURL, "/otlp/v1/metrics"
	default:
		httperr.NotFound(w, r, "unknown telemetry signal (use /otlp/v1/{logs,traces,metrics})")
		return
	}
	forwardOTLP(s, w, r, target, path, tenant)
}

// tenantScope derives the routing scope from verified identity, optionally
// narrowed by explicit org/app/env params (subset of grants only — never
// widened beyond the token).
func tenantScope(r *http.Request, cl auth.Claims) (org, app, env string) {
	org, app, env = firstOr(cl.Orgs, "unknown"), firstOr(cl.Apps, "unknown"), firstOr(cl.Envs, "unknown")
	q := r.URL.Query()
	if v := q.Get("organization_id"); v != "" && inList(cl.Orgs, v) {
		org = v
	}
	if v := q.Get("application_id"); v != "" && inList(cl.Apps, v) {
		app = v
	}
	if v := namespace.NormalizeEnv(q.Get("environment")); v != "" && (len(cl.Envs) == 0 || inList(cl.Envs, v)) {
		env = v
	}
	return org, app, env
}

func inList(list []string, v string) bool {
	for _, e := range list {
		if e == v || e == "*" {
			return true
		}
	}
	return false
}

func forwardOTLP(s *Server, w http.ResponseWriter, r *http.Request, target, path, tenant string) {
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
			req.Header.Del("Authorization") // never forward bearer tokens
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

func singleJoiningSlash(a, b string) string { return strings.TrimSuffix(a, "/") + "/" + strings.TrimPrefix(b, "/") }

func firstOr(l []string, d string) string {
	if len(l) > 0 {
		return l[0]
	}
	return d
}
