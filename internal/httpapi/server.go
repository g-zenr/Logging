// Package httpapi implements the authenticated Logging gateway: auth,
// scope enforcement, ingestion, query, retention, export, delivery admin,
// telemetry proxying and operational endpoints.
package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/authorization"
	"github.com/g-zenr/Logging/internal/config"
	"github.com/g-zenr/Logging/internal/events"
	"github.com/g-zenr/Logging/internal/httperr"
	"github.com/g-zenr/Logging/internal/namespace"
	"github.com/g-zenr/Logging/internal/quotas"
	"github.com/g-zenr/Logging/internal/sso"
	"github.com/g-zenr/Logging/internal/storage"
	"github.com/g-zenr/Logging/internal/store"
)

type Server struct {
	Cfg       *config.Config
	DB        *storage.DB
	Validator auth.Validator
	SSO       *sso.Client
	Quotas    *quotas.Limiter
	Version   string

	ingested *prometheus.CounterVec
	rejected *prometheus.CounterVec
}

func New(cfg *config.Config, db *storage.DB, v auth.Validator, version string) *Server {
	s := &Server{Cfg: cfg, DB: db, Validator: v, SSO: sso.NewClient(cfg.SSOAuthorizeURL), Quotas: quotas.New(100, 200), Version: version}
	s.ingested = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "logging_ingested_total", Help: "ingested events"}, []string{"category", "app"})
	s.rejected = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "logging_rejected_total", Help: "rejected events"}, []string{"reason"})
	prometheus.MustRegister(s.ingested, s.rejected)
	return s
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(s.cors)
	r.Use(s.bodyLimit(1 << 20))
	r.Use(s.requestTimeout(30 * time.Second))
	r.Get("/health/live", s.live)
	r.Get("/health/ready", s.ready)
	r.Get("/version", s.version)
	r.Handle("/metrics", promhttp.Handler())
	r.Route("/v1", func(r chi.Router) {
		r.Use(s.authenticate)
		r.Post("/logs", s.ingestCategory("log", auth.PermLogsWrite))
		r.Post("/logs/batch", s.ingestBatch("log", auth.PermLogsWrite))
		r.Get("/logs", s.query("logging.log_entries", auth.PermLogsRead))
		r.Get("/logs/{id}", s.getByID("logging.log_entries", auth.PermLogsRead))
		r.Post("/activity/events", s.ingestCategory("activity", auth.PermActWrite))
		r.Post("/activity/events/batch", s.ingestBatch("activity", auth.PermActWrite))
		r.Get("/activity/events", s.query("logging.activity_events", auth.PermActRead))
		r.Get("/activity/events/{id}", s.getByID("logging.activity_events", auth.PermActRead))
		r.Get("/activity/summary", s.summary("logging.activity_events", auth.PermActRead))
		r.Get("/activity/users/{id}/timeline", s.actorTimeline("logging.activity_events"))
		r.Post("/audit/events", s.ingestCategory("audit", auth.PermAuditWrite))
		r.Post("/audit/events/batch", s.ingestBatch("audit", auth.PermAuditWrite))
		r.Get("/audit/events", s.query("logging.audit_events", auth.PermAuditRead))
		r.Get("/audit/events/{id}", s.getByID("logging.audit_events", auth.PermAuditRead))
		r.Get("/audit/resources/{type}/{id}/history", s.resourceHistory("logging.audit_events", auth.PermAuditRead))
		r.Post("/audit/integrity/verify", s.integrityVerify)
		r.Get("/audit/integrity/status", s.integrityStatus)
		r.Post("/security/events", s.ingestCategory("security", auth.PermSecWrite))
		r.Post("/security/events/batch", s.ingestBatch("security", auth.PermSecWrite))
		r.Get("/security/events", s.query("logging.security_events", auth.PermSecRead))
		r.Get("/security/events/{id}", s.getByID("logging.security_events", auth.PermSecRead))
		r.Post("/business/events", s.ingestCategory("business", auth.PermBizWrite))
		r.Post("/business/events/batch", s.ingestBatch("business", auth.PermBizWrite))
		r.Get("/business/events", s.query("logging.business_events", auth.PermBizRead))
		r.Get("/business/events/{id}", s.getByID("logging.business_events", auth.PermBizRead))
		r.Get("/applications", s.listApps)
		r.Get("/applications/{id}", s.getApp)
		r.Get("/services", s.listServices)
		r.Get("/services/{id}", s.getService)
		r.Get("/statistics", s.statistics)
		r.Get("/statistics/services", s.statistics)
		r.Get("/statistics/severity", s.statistics)
		r.Get("/statistics/categories", s.statistics)
		r.Get("/retention/policies", s.listRetention)
		r.Put("/retention/policies/{id}", s.putRetention)
		r.Post("/retention/dry-run", s.retentionDryRun)
		r.Post("/retention/execute", s.retentionExecute)
		r.Post("/exports", s.createExport)
		r.Get("/exports", s.listExports)
		r.Get("/exports/{id}", s.getExport)
		r.Get("/exports/{id}/download", s.downloadExport)
		r.Get("/delivery/status", s.deliveryStatus)
		r.Get("/delivery/dead-letters", s.listDeadLetters)
		r.Post("/delivery/dead-letters/{id}/replay", s.replayDeadLetter)
	})
	// Authenticated telemetry ingestion (OTLP): gateway-native per-tenant fanout.
	r.Route("/otlp", func(r chi.Router) {
		r.Use(s.authenticate)
		r.HandleFunc("/*", s.telemetryProxy)
	})
	// Scoped telemetry query proxies (tenant-enforced, backends never direct).
	r.Route("/v1/telemetry", func(r chi.Router) {
		r.Use(s.authenticate)
		r.Get("/loki/query", s.lokiQuery)
		r.Get("/tempo/traces/{traceID}", s.tempoTrace)
		r.Get("/mimir/query", s.mimirQuery)
	})
	// Backend-compatible proxy roots for Grafana (OAuth token forwarding).
	r.Route("/proxy", func(r chi.Router) {
		r.Use(s.authenticate)
		r.HandleFunc("/loki/*", s.proxyLoki)
		r.HandleFunc("/tempo/*", s.proxyTempo)
		r.HandleFunc("/mimir/*", s.proxyMimir)
	})
	return r
}

// --- middleware ---

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) bodyLimit(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) requestTimeout(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), d)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Cfg.IsProduction() && s.Validator == nil {
			httperr.Unauthorized(w, r, "authentication unavailable")
			return
		}
		if s.Validator == nil {
			httperr.Unauthorized(w, r, "authentication unavailable")
			return
		}
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			s.rejected.WithLabelValues("no-credentials").Inc()
			httperr.Unauthorized(w, r, "missing bearer token")
			return
		}
		cl, err := s.Validator.Validate(r.Context(), strings.TrimPrefix(h, "Bearer "))
		if err != nil {
			s.rejected.WithLabelValues("invalid-token").Inc()
			httperr.Unauthorized(w, r, "invalid token")
			return
		}
		next.ServeHTTP(w, r.WithContext(auth.WithClaims(r.Context(), cl)))
	})
}

// --- operational ---

func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "alive", "version": s.Version})
}
func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"version": s.Version})
}
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if s.DB == nil {
		httperr.Write(w, r, 503, "Not Ready", "database unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.DB.Pool.Ping(ctx); err != nil {
		httperr.Write(w, r, 503, "Not Ready", "database unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ready"})
}

// --- ingestion ---

type ingestResult struct {
	EventID   string `json:"event_id"`
	Duplicate bool   `json:"duplicate,omitempty"`
	Error     string `json:"error,omitempty"`
}

func (s *Server) decodeEnvelope(r *http.Request) (*events.Envelope, error) {
	var e events.Envelope
	dec := json.NewDecoder(io.LimitReader(r.Body, events.MaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, err
	}
	return &e, nil
}

func bearerOf(r *http.Request) string {
	h := r.Header.Get("Authorization")
	return strings.TrimPrefix(h, "Bearer ")
}

func (s *Server) enforce(r *http.Request, perm string, e *events.Envelope) (auth.Claims, error) {
	if _, ok := auth.FromContext(r.Context()); !ok {
		return auth.Claims{}, authorization.ErrDenied
	}
	// Trusted producer = verified subject; claimed actor stays as business data.
	return authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{
		Org: e.OrganizationID, App: e.ApplicationID, Env: namespace.NormalizeEnv(e.Environment),
	}, actorID(e), s.SSO, bearerOf(r))
}

func actorID(e *events.Envelope) string {
	if e.Actor != nil {
		return e.Actor.ID
	}
	return ""
}

func (s *Server) ingestCategory(category, perm string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		e, err := s.decodeEnvelope(r)
		if err != nil {
			httperr.BadRequest(w, r, "invalid JSON: "+err.Error())
			return
		}
		e.Category = category
		cl, err := s.enforce(r, perm, e)
		if err != nil {
			httperr.Forbidden(w, r, "denied")
			return
		}
		if !s.Quotas.Allow(e.ApplicationID + "/" + e.Environment) {
			s.rejected.WithLabelValues("rate-limited").Inc()
			httperr.TooMany(w, r, "rate limit exceeded")
			return
		}
		dup, err := store.Insert(store.WithSubject(r.Context(), cl.Subject), s.DB, e, cl.Subject, false)
		if err != nil {
			httperr.BadRequest(w, r, err.Error())
			return
		}
		s.ingested.WithLabelValues(category, e.ApplicationID).Inc()
		writeJSON(w, 202, ingestResult{EventID: e.EventID, Duplicate: dup})
	}
}

func (s *Server) ingestBatch(category, perm string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var list []*events.Envelope
		if err := json.NewDecoder(io.LimitReader(r.Body, events.MaxBodyBytes)).Decode(&list); err != nil {
			httperr.BadRequest(w, r, "invalid JSON batch")
			return
		}
		if len(list) == 0 || len(list) > events.MaxBatchSize {
			httperr.BadRequest(w, r, "batch size must be 1..500")
			return
		}
		cl, _ := auth.FromContext(r.Context())
		results := make([]ingestResult, 0, len(list))
		for _, e := range list {
			e.Category = category
			if _, err := s.enforce(r, perm, e); err != nil {
				results = append(results, ingestResult{EventID: e.EventID, Error: "denied"})
				continue
			}
			if !s.Quotas.Allow(e.ApplicationID + "/" + e.Environment) {
				results = append(results, ingestResult{EventID: e.EventID, Error: "rate-limited"})
				continue
			}
			dup, err := store.Insert(store.WithSubject(r.Context(), cl.Subject), s.DB, e, cl.Subject, false)
			if err != nil {
				results = append(results, ingestResult{EventID: e.EventID, Error: err.Error()})
				continue
			}
			s.ingested.WithLabelValues(category, e.ApplicationID).Inc()
			results = append(results, ingestResult{EventID: e.EventID, Duplicate: dup})
		}
		// Partial acceptance with per-event results (documented, not atomic).
		writeJSON(w, 207, map[string]any{"results": results})
	}
}

// --- query ---

var readPerms = map[string]string{
	"logging.log_entries":      auth.PermLogsRead,
	"logging.activity_events":  auth.PermActRead,
	"logging.audit_events":     auth.PermAuditRead,
	"logging.security_events":  auth.PermSecRead,
	"logging.business_events":  auth.PermBizRead,
}

func scopeFromQuery(r *http.Request) (org, app, env string) {
	return r.URL.Query().Get("organization_id"), r.URL.Query().Get("application_id"), namespace.NormalizeEnv(r.URL.Query().Get("environment"))
}

func (s *Server) query(table, perm string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		org, app, env := scopeFromQuery(r)
		if org == "" || app == "" {
			httperr.BadRequest(w, r, "organization_id and application_id required")
			return
		}
		selfActor := ""
		if strings.Contains(r.URL.Path, "activity") {
			selfActor = r.URL.Query().Get("actor_id")
		}
		cl, err := authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{Org: org, App: app, Env: env}, selfActor, s.SSO, bearerOf(r))
		if err != nil {
			httperr.Forbidden(w, r, "denied")
			return
		}
		q := r.URL.Query()
		f := store.Filter{Org: org, App: app, Env: env,
			Service: q.Get("service"), Severity: q.Get("severity"),
			EventType: q.Get("event_type"), ActorID: q.Get("actor_id"),
			ResourceType: q.Get("resource_type"), ResourceID: q.Get("resource_id"),
			Outcome: q.Get("outcome"), CorrelationID: q.Get("correlation_id"),
			TraceID: q.Get("trace_id"), Query: q.Get("q"), Cursor: q.Get("cursor"),
		}
		if v := q.Get("limit"); v != "" {
			n := 0
			for _, c := range v {
				if c >= '0' && c <= '9' {
					n = n*10 + int(c-'0')
				}
			}
			f.Limit = n
		}
		page, err := store.Query(store.WithSubject(r.Context(), cl.Subject), s.DB, table, f, cl.Subject)
		if err != nil {
			httperr.Internal(w, r)
			return
		}
		writeJSON(w, 200, page)
	}
}

func (s *Server) getByID(table, perm string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := chi.URLParam(r, "id")
		org, app, env := scopeFromQuery(r)
		if org == "" || app == "" {
			httperr.BadRequest(w, r, "organization_id and application_id required")
			return
		}
		cl, err := authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{Org: org, App: app, Env: env}, "", s.SSO, bearerOf(r))
		if err != nil {
			httperr.Forbidden(w, r, "denied")
			return
		}
		m, err := store.GetByID(store.WithSubject(r.Context(), cl.Subject), s.DB, table, org, app, env, id, cl.Subject)
		if err != nil {
			httperr.Internal(w, r)
			return
		}
		if m == nil {
			httperr.NotFound(w, r, "event not found")
			return
		}
		writeJSON(w, 200, m)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

var _ = uuid.NewString
var _ = time.Now
