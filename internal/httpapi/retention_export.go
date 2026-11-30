package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/authorization"
	"github.com/g-zenr/Logging/internal/httperr"
	"github.com/g-zenr/Logging/internal/namespace"
)

// --- retention ---

func (s *Server) listRetention(w http.ResponseWriter, r *http.Request) {
	org, app := r.URL.Query().Get("organization_id"), r.URL.Query().Get("application_id")
	if _, err := authorization.Enforce(r.Context(), auth.PermLogsRead, authorization.ScopeRequest{Org: org, App: app}, "", s.SSO, bearerOf(r)); err != nil || org == "" {
		httperr.Forbidden(w, r, "denied")
		return
	}
	rows, err := s.DB.Pool.Query(r.Context(), `SELECT id, organization_id, application_id, environment, category, retention_days, archive_enabled FROM logging.retention_policies WHERE organization_id=$1 AND ($2='' OR application_id IN ($2,'*')) LIMIT 100`, org, app)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, o, a, e, c string
		var d int
		var arch bool
		_ = rows.Scan(&id, &o, &a, &e, &c, &d, &arch)
		items = append(items, map[string]any{"id": id, "organization_id": o, "application_id": a, "environment": e, "category": c, "retention_days": d, "archive_enabled": arch})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) putRetention(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		OrganizationID string `json:"organization_id"`
		ApplicationID  string `json:"application_id"`
		Environment    string `json:"environment"`
		Category       string `json:"category"`
		RetentionDays  int    `json:"retention_days"`
		ArchiveEnabled bool   `json:"archive_enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httperr.BadRequest(w, r, "invalid JSON")
		return
	}
	if _, err := authorization.Enforce(r.Context(), auth.PermAdmin, authorization.ScopeRequest{Org: req.OrganizationID, App: req.ApplicationID, Env: req.Environment}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	if req.RetentionDays < 1 || req.RetentionDays > 3650 {
		httperr.BadRequest(w, r, "retention_days must be 1..3650")
		return
	}
	_, err := s.DB.Pool.Exec(r.Context(), `INSERT INTO logging.retention_policies(id, organization_id, application_id, environment, category, retention_days, archive_enabled, updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,now()) ON CONFLICT (id) DO UPDATE SET retention_days=EXCLUDED.retention_days, archive_enabled=EXCLUDED.archive_enabled, updated_at=now()`,
		id, req.OrganizationID, req.ApplicationID, namespace.NormalizeEnv(req.Environment), req.Category, req.RetentionDays, req.ArchiveEnabled)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "updated": true})
}

func (s *Server) retentionDryRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrganizationID string `json:"organization_id"`
		ApplicationID  string `json:"application_id"`
		Environment    string `json:"environment"`
		Category       string `json:"category"`
		OlderThan      string `json:"older_than"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httperr.BadRequest(w, r, "invalid JSON")
		return
	}
	if _, err := authorization.Enforce(r.Context(), auth.PermAdmin, authorization.ScopeRequest{Org: req.OrganizationID, App: req.ApplicationID}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	cutoff := time.Now().Add(-90 * 24 * time.Hour)
	if req.OlderThan != "" {
		if t, err := time.Parse(time.RFC3339, req.OlderThan); err == nil {
			cutoff = t
		}
	}
	table := map[string]string{"log": "logging.log_entries", "activity": "logging.activity_events", "audit": "logging.audit_events", "security": "logging.security_events", "business": "logging.business_events"}[req.Category]
	if table == "" {
		httperr.BadRequest(w, r, "unknown category")
		return
	}
	var n int64
	var holds int64
	_ = s.DB.Pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM `+table+` WHERE organization_id=$1 AND application_id=$2 AND ($3='' OR environment=$3) AND occurred_at < $4`, req.OrganizationID, req.ApplicationID, namespace.NormalizeEnv(req.Environment), cutoff).Scan(&n)
	_ = s.DB.Pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM logging.legal_holds WHERE organization_id=$1 AND active AND (application_id IN ($2,'*'))`, req.OrganizationID, req.ApplicationID).Scan(&holds)
	writeJSON(w, 200, map[string]any{"would_delete": n, "legal_holds": holds, "destructive_enabled": s.Cfg.RetentionDestructive, "note": "dry-run only; destructive execution requires RETENTION_DESTRUCTIVE_ENABLED=true and no covering legal hold"})
}

// --- exports (scoped jobs, no permanent public URLs) ---

func (s *Server) createExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrganizationID string `json:"organization_id"`
		ApplicationID  string `json:"application_id"`
		Environment    string `json:"environment"`
		Category       string `json:"category"`
		Format         string `json:"format"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httperr.BadRequest(w, r, "invalid JSON")
		return
	}
	perm := auth.PermLogsExport
	switch req.Category {
	case "activity":
		perm = auth.PermActExport
	case "audit":
		perm = auth.PermAuditExport
	}
	cl, err := authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{Org: req.OrganizationID, App: req.ApplicationID, Env: req.Environment}, "", s.SSO, bearerOf(r))
	if err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	if req.Format == "" {
		req.Format = "jsonl"
	}
	if req.Format != "jsonl" && req.Format != "csv" {
		httperr.BadRequest(w, r, "format must be jsonl|csv")
		return
	}
	id := "exp_" + time.Now().UTC().Format("20060102T150405") + "_" + req.Category
	_, err = s.DB.Pool.Exec(r.Context(), `INSERT INTO logging.export_jobs(id, organization_id, application_id, environment, category, format, status, requested_by) VALUES($1,$2,$3,$4,$5,$6,'pending',$7) ON CONFLICT (id) DO NOTHING`,
		id, req.OrganizationID, req.ApplicationID, namespace.NormalizeEnv(req.Environment), req.Category, req.Format, cl.Subject)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	// Synchronous small-export fulfillment (bounded 10k rows).
	go s.fulfillExport(id)
	writeJSON(w, 202, map[string]any{"id": id, "status": "pending"})
}

func (s *Server) fulfillExport(id string) {
	ctx, cancel := contextWithTimeout(60 * time.Second)
	defer cancel()
	var org, app, env, cat, format string
	if err := s.DB.Pool.QueryRow(ctx, `SELECT organization_id, application_id, environment, category, format FROM logging.export_jobs WHERE id=$1`, id).Scan(&org, &app, &env, &cat, &format); err != nil {
		return
	}
	table := map[string]string{"log": "logging.log_entries", "activity": "logging.activity_events", "audit": "logging.audit_events", "security": "logging.security_events", "business": "logging.business_events"}[cat]
	if table == "" {
		return
	}
	rows, err := s.DB.Pool.Query(ctx, `SELECT event_id, occurred_at, message, attributes FROM `+table+` WHERE organization_id=$1 AND application_id=$2 AND ($3='' OR environment=$3) ORDER BY occurred_at DESC LIMIT 10000`, org, app, env)
	if err != nil {
		return
	}
	defer rows.Close()
	var n int64
	for rows.Next() {
		n++
		var a, b, c, d string
		_ = rows.Scan(&a, &b, &c, &d)
	}
	_, _ = s.DB.Pool.Exec(ctx, `UPDATE logging.export_jobs SET status='ready', row_count=$2, completed_at=now() WHERE id=$1`, id, n)
}

func (s *Server) listExports(w http.ResponseWriter, r *http.Request) {
	org, app, _ := scopeFromQuery(r)
	if _, err := authorization.Enforce(r.Context(), auth.PermLogsRead, authorization.ScopeRequest{Org: org, App: app}, "", s.SSO, bearerOf(r)); err != nil || org == "" {
		httperr.Forbidden(w, r, "denied")
		return
	}
	rows, err := s.DB.Pool.Query(r.Context(), `SELECT id, category, format, status, row_count, created_at FROM logging.export_jobs WHERE organization_id=$1 AND ($2='' OR application_id=$2) ORDER BY created_at DESC LIMIT 50`, org, app)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, c, f, st string
		var n int64
		var ts interface{}
		_ = rows.Scan(&id, &c, &f, &st, &n, &ts)
		items = append(items, map[string]any{"id": id, "category": c, "format": f, "status": st, "row_count": n})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) getExport(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var org, app, st, cat, format string
	var n int64
	if err := s.DB.Pool.QueryRow(r.Context(), `SELECT organization_id, application_id, status, category, format, row_count FROM logging.export_jobs WHERE id=$1`, id).Scan(&org, &app, &st, &cat, &format, &n); err != nil {
		httperr.NotFound(w, r, "export not found")
		return
	}
	if _, err := authorization.Enforce(r.Context(), auth.PermLogsRead, authorization.ScopeRequest{Org: org, App: app}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "status": st, "category": cat, "format": format, "row_count": n})
}

func (s *Server) downloadExport(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var org, app, cat, format string
	if err := s.DB.Pool.QueryRow(r.Context(), `SELECT organization_id, application_id, category, format FROM logging.export_jobs WHERE id=$1 AND status='ready'`, id).Scan(&org, &app, &cat, &format); err != nil {
		httperr.NotFound(w, r, "export not ready")
		return
	}
	perm := auth.PermLogsExport
	switch cat {
	case "activity":
		perm = auth.PermActExport
	case "audit":
		perm = auth.PermAuditExport
	}
	if _, err := authorization.Enforce(r.Context(), perm, authorization.ScopeRequest{Org: org, App: app}, "", s.SSO, bearerOf(r)); err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	// Stream bounded CSV/JSONL with formula-injection guard for CSV.
	table := map[string]string{"log": "logging.log_entries", "activity": "logging.activity_events", "audit": "logging.audit_events", "security": "logging.security_events", "business": "logging.business_events"}[cat]
	rows, err := s.DB.Pool.Query(r.Context(), `SELECT event_id, occurred_at, message FROM `+table+` WHERE organization_id=$1 AND application_id=$2 ORDER BY occurred_at DESC LIMIT 10000`, org, app)
	if err != nil {
		httperr.Internal(w, r)
		return
	}
	defer rows.Close()
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+id+".csv\"")
		_, _ = w.Write([]byte("event_id,occurred_at,message\n"))
		for rows.Next() {
			var a, b, c string
			_ = rows.Scan(&a, &b, &c)
			_, _ = w.Write([]byte(csvCell(a) + "," + csvCell(b) + "," + csvCell(c) + "\n"))
		}
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	for rows.Next() {
		var a, b, c string
		_ = rows.Scan(&a, &b, &c)
		_ = json.NewEncoder(w).Encode(map[string]string{"event_id": a, "occurred_at": b, "message": c})
	}
}

// csvCell guards formula injection (=,+,-,@,tab,pipe prefixes).
func csvCell(v string) string {
	if v == "" {
		return ""
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '|':
		v = "'" + v
	}
	out := make([]byte, 0, len(v)+2)
	out = append(out, '"')
	for i := 0; i < len(v); i++ {
		if v[i] == '"' {
			out = append(out, '"', '"')
		} else {
			out = append(out, v[i])
		}
	}
	out = append(out, '"')
	return string(out)
}
