package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/authorization"
	"github.com/g-zenr/Logging/internal/httperr"
	"github.com/g-zenr/Logging/internal/namespace"
	"github.com/g-zenr/Logging/internal/redaction"
	"github.com/g-zenr/Logging/internal/storage"
)

// exportDir holds fulfilled export files (local profile: tmpfs; production:
// object storage — see PRODUCTION_REFERENCE).
const exportDir = "/tmp/logging-exports"

// exportTTL bounds how long a fulfilled export remains downloadable.
const exportTTL = 24 * time.Hour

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
	ctx, cancel := contextWithTimeout(120 * time.Second)
	defer cancel()
	var org, app, env, cat, format string
	if err := s.DB.Pool.QueryRow(ctx, `SELECT organization_id, application_id, environment, category, format FROM logging.export_jobs WHERE id=$1`, id).Scan(&org, &app, &env, &cat, &format); err != nil {
		return
	}
	mark := func(status string) {
		_, _ = s.DB.Pool.Exec(ctx, `UPDATE logging.export_jobs SET status=$2 WHERE id=$1`, id, status)
	}
	table := map[string]string{"log": "logging.log_entries", "activity": "logging.activity_events", "audit": "logging.audit_events", "security": "logging.security_events", "business": "logging.business_events"}[cat]
	if table == "" {
		mark("failed")
		return
	}
	mark("processing")
	rows, err := s.DB.Pool.Query(ctx, `SELECT event_id, occurred_at, severity, event_type, message, actor_id, attributes FROM `+table+` WHERE organization_id=$1 AND application_id=$2 AND ($3='' OR environment=$3) ORDER BY occurred_at DESC LIMIT 10000`, org, app, env)
	if err != nil {
		mark("failed")
		return
	}
	defer rows.Close()
	if err := os.MkdirAll(exportDir, 0o700); err != nil {
		mark("failed")
		return
	}
	tmp, err := os.CreateTemp(exportDir, id+".*.tmp")
	if err != nil {
		mark("failed")
		return
	}
	tmpName := tmp.Name()
	h := sha256.New()
	w := io.MultiWriter(tmp, h)
	pol := redaction.DefaultPolicy()
	var n int64
	if format == "csv" {
		_, _ = io.WriteString(w, "event_id,occurred_at,severity,event_type,message,actor_id,attributes\n")
	}
	for rows.Next() {
		var eid, sev, etype, msg, actor, attrs string
		var occ time.Time
		if err := rows.Scan(&eid, &occ, &sev, &etype, &msg, &actor, &attrs); err != nil {
			_, _ = s.DB.Pool.Exec(ctx, `UPDATE logging.export_jobs SET status='failed' WHERE id=$1`, id)
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			_ = rows.Err()
			rows.Close()
			return
		}
		occStr := occ.UTC().Format(time.RFC3339Nano)
		// Export redaction: attributes sanitized, message control-stripped.
		var am map[string]any
		_ = json.Unmarshal([]byte(attrs), &am)
		am = redaction.SanitizeMap(am, pol)
		ab, _ := json.Marshal(am)
		clean := redaction.SanitizeMap(map[string]any{"m": msg}, pol)["m"].(string)
		if format == "csv" {
			_, _ = io.WriteString(w, csvCell(eid)+","+csvCell(occStr)+","+csvCell(sev)+","+csvCell(etype)+","+csvCell(clean)+","+csvCell(actor)+","+csvCell(string(ab))+"\n")
		} else {
			rec, _ := json.Marshal(map[string]any{"event_id": eid, "occurred_at": occStr, "severity": sev, "event_type": etype, "message": clean, "actor_id": actor, "attributes": am})
			_, _ = w.Write(append(rec, '\n'))
		}
		n++
	}
	_ = rows.Err()
	_ = tmp.Close()
	sum := hex.EncodeToString(h.Sum(nil))
	final := filepath.Join(exportDir, id+"."+format)
	_ = os.Rename(tmpName, final)
	_, _ = s.DB.Pool.Exec(ctx, `UPDATE logging.export_jobs SET status='ready', row_count=$2, result_path=$3, checksum=$4, completed_at=now() WHERE id=$1`, id, n, final, sum)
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
	var org, app, cat, format, status, resultPath, checksum string
	var completedAt *time.Time
	if err := s.DB.Pool.QueryRow(r.Context(), `SELECT organization_id, application_id, category, format, status, COALESCE(result_path,''), COALESCE(checksum,''), completed_at FROM logging.export_jobs WHERE id=$1`, id).Scan(&org, &app, &cat, &format, &status, &resultPath, &checksum, &completedAt); err != nil {
		httperr.NotFound(w, r, "export not found")
		return
	}
	if status != "ready" || completedAt == nil {
		httperr.Write(w, r, http.StatusTooEarly, "Export Not Ready", "export is "+status)
		return
	}
	// Expiry: fulfilled exports are downloadable for exportTTL.
	if time.Since(*completedAt) > exportTTL {
		_, _ = s.DB.Pool.Exec(r.Context(), `UPDATE logging.export_jobs SET status='expired' WHERE id=$1`, id)
		_ = os.Remove(resultPath)
		httperr.Write(w, r, http.StatusGone, "Export Expired", "fulfilled exports expire after 24h; request a new one")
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
	if !validExportPath(resultPath, id) {
		httperr.Internal(w, r)
		return
	}
	f, err := os.Open(resultPath)
	if err != nil {
		httperr.NotFound(w, r, "export file unavailable")
		return
	}
	defer f.Close()
	w.Header().Set("X-Checksum-Sha256", checksum)
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	w.Header().Set("Content-Disposition", "attachment; filename=\""+id+"."+format+"\"")
	_, _ = io.Copy(w, f)
}

// validExportPath confines downloads to the export directory (no traversal).
func validExportPath(p, id string) bool {
	if p == "" {
		return false
	}
	clean := filepath.Clean(p)
	if filepath.Dir(clean) != filepath.Clean(exportDir) {
		return false
	}
	base := filepath.Base(clean)
	return strings.HasPrefix(base, id+".")
}

// retentionExecute performs scoped destructive deletion. Guards:
// RETENTION_DESTRUCTIVE_ENABLED=true, non-production, explicit confirm,
// no covering legal hold. Audit deletions are themselves audit-recorded.
func (s *Server) retentionExecute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrganizationID string `json:"organization_id"`
		ApplicationID  string `json:"application_id"`
		Environment    string `json:"environment"`
		Category       string `json:"category"`
		OlderThan      string `json:"older_than"`
		Confirm        bool   `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httperr.BadRequest(w, r, "invalid JSON")
		return
	}
	cl, err := authorization.Enforce(r.Context(), auth.PermAdmin, authorization.ScopeRequest{Org: req.OrganizationID, App: req.ApplicationID, Env: req.Environment}, "", s.SSO, bearerOf(r))
	if err != nil {
		httperr.Forbidden(w, r, "denied")
		return
	}
	if !req.Confirm {
		httperr.BadRequest(w, r, "confirm must be true for destructive execution")
		return
	}
	if !s.Cfg.RetentionDestructive || s.Cfg.IsProduction() {
		httperr.Forbidden(w, r, "destructive retention not enabled for this environment")
		return
	}
	cutoff := time.Now().Add(-90 * 24 * time.Hour)
	if req.OlderThan != "" {
		t, err := time.Parse(time.RFC3339, req.OlderThan)
		if err != nil {
			httperr.BadRequest(w, r, "older_than must be RFC3339")
			return
		}
		cutoff = t
	}
	table := map[string]string{"log": "logging.log_entries", "activity": "logging.activity_events", "audit": "logging.audit_events", "security": "logging.security_events", "business": "logging.business_events"}[req.Category]
	if table == "" {
		httperr.BadRequest(w, r, "unknown category")
		return
	}
	ctx := r.Context()
	var holds int64
	_ = s.DB.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM logging.legal_holds WHERE organization_id=$1 AND active AND (application_id IN ($2,'*'))`, req.OrganizationID, req.ApplicationID).Scan(&holds)
	if holds > 0 {
		httperr.Write(w, r, http.StatusConflict, "Legal Hold", "active legal hold covers this scope; retention refused")
		return
	}
	env := namespace.NormalizeEnv(req.Environment)
	var deleted int64
	for {
		tx, err := s.DB.Pool.Begin(ctx)
		if err != nil {
			httperr.Internal(w, r)
			return
		}
		if err := storage.WithScope(ctx, tx, req.OrganizationID, req.ApplicationID, env, cl.Subject); err != nil {
			_ = tx.Rollback(ctx)
			httperr.Internal(w, r)
			return
		}
		if req.Category == "audit" {
			_, _ = tx.Exec(ctx, `SELECT set_config('logging.allow_audit_mutation', 'on', true)`)
		}
		var batch int64
		ct, err := tx.Exec(ctx, `WITH doomed AS (SELECT id FROM `+table+` WHERE organization_id=$1 AND application_id=$2 AND ($3='' OR environment=$3) AND occurred_at < $4 LIMIT 1000) DELETE FROM `+table+` USING doomed WHERE `+table+`.id = doomed.id`, req.OrganizationID, req.ApplicationID, env, cutoff)
		if err != nil {
			_ = tx.Rollback(ctx)
			httperr.Internal(w, r)
			return
		}
		batch = ct.RowsAffected()
		if err := tx.Commit(ctx); err != nil {
			httperr.Internal(w, r)
			return
		}
		deleted += batch
		if batch == 0 {
			break
		}
		if deleted > 100000 {
			break // bounded per call; repeat for more
		}
	}
	// Self-audit the retention execution (append-only, non-recursive direct insert).
	selfID := "ret-" + time.Now().UTC().Format("20060102T150405.000000000")
	_, _ = s.DB.Pool.Exec(ctx, `INSERT INTO logging.audit_events(event_id, occurred_at, organization_id, application_id, environment, service, verified_producer, severity, event_type, message, actor_id, actor_type, resource_type, outcome, attributes, integrity_hash) VALUES($1, now(), $2, $3, $4, 'retention', $5, 'WARN', 'retention.executed', $6, $5, 'user', 'retention', 'success', $7, '')`,
		selfID, req.OrganizationID, req.ApplicationID, env, cl.Subject, "retention executed", `{"category":"`+req.Category+`"}`)
	writeJSON(w, 200, map[string]any{"deleted": deleted, "self_audit_event": selfID})
}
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
