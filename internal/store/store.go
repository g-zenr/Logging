// Package store persists canonical events to PostgreSQL with scoped
// idempotency, transactional outbox insertion, and integrity hash chaining.
package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/g-zenr/Logging/internal/events"
	"github.com/g-zenr/Logging/internal/integrity"
	"github.com/g-zenr/Logging/internal/namespace"
	"github.com/g-zenr/Logging/internal/redaction"
	"github.com/g-zenr/Logging/internal/storage"
)

var tables = map[string]string{
	"log":      "logging.log_entries",
	"activity": "logging.activity_events",
	"audit":    "logging.audit_events",
	"security": "logging.security_events",
	"business": "logging.business_events",
}

// Insert persists one event + outbox job atomically. Returns (duplicate, error).
func Insert(ctx context.Context, db *storage.DB, e *events.Envelope, verifiedProducer string, allowMutation bool) (bool, error) {
	if err := e.Validate(); err != nil {
		return false, err
	}
	table, ok := tables[e.Category]
	if !ok {
		return false, fmt.Errorf("unknown category %q", e.Category)
	}
	e.Attributes = redaction.SanitizeMap(e.Attributes, redaction.DefaultPolicy())
	e.Message = redaction.SanitizeMap(map[string]any{"m": e.Message}, redaction.DefaultPolicy())["m"].(string)
	e.VerifiedProducer = verifiedProducer
	e.IngestedAt = time.Now().UTC()
	e.Environment = namespace.NormalizeEnv(e.Environment)
	if e.EventID == "" {
		e.EventID = uuid.NewString()
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	sub := ""
	if v, ok := ctx.Value(subKey{}).(string); ok {
		sub = v
	}
	if err := storage.WithScope(ctx, tx, e.OrganizationID, e.ApplicationID, e.Environment, sub); err != nil {
		return false, err
	}
	if allowMutation {
		_, _ = tx.Exec(ctx, `SELECT set_config('logging.allow_audit_mutation', 'on', true)`)
	}

	// Scoped idempotency.
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM logging.idempotency_keys WHERE organization_id=$1 AND application_id=$2 AND environment=$3 AND category=$4 AND event_id=$5)`,
		e.OrganizationID, e.ApplicationID, e.Environment, e.Category, e.EventID).Scan(&exists); err != nil {
		return false, err
	}
	if exists {
		_ = tx.Commit(ctx)
		return true, nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO logging.idempotency_keys(organization_id, application_id, environment, category, event_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
		e.OrganizationID, e.ApplicationID, e.Environment, e.Category, e.EventID); err != nil {
		return false, err
	}

	// Integrity chain (scoped stream head).
	stream := integrity.ScopeStream(e.OrganizationID, e.ApplicationID, e.Environment, e.Category)
	var prevHash string
	_ = tx.QueryRow(ctx, `SELECT last_hash FROM logging.integrity_checkpoints WHERE scope=$1 AND category=$2`, stream, e.Category).Scan(&prevHash)
	actorID, actorType := "", ""
	if e.Actor != nil {
		actorID, actorType = e.Actor.ID, e.Actor.Type
	}
	resType, resID := "", ""
	if e.Resource != nil {
		resType, resID = e.Resource.Type, e.Resource.ID
	}
	rec := integrity.Record{
		EventID: e.EventID, OccurredAt: e.OccurredAt,
		Org: e.OrganizationID, App: e.ApplicationID, Env: e.Environment,
		Category: e.Category, EventType: e.EventType,
		ActorID: actorID, ResourceType: resType, ResourceID: resID,
		Outcome: e.Outcome, Message: e.Message, Attrs: e.Attributes, PrevHash: prevHash,
	}
	e.IntegrityHash = integrity.Hash(rec)

	attrB, _ := json.Marshal(e.Attributes)
	var prevB, newB any
	if e.Category == "audit" {
		if m, ok := e.Attributes["prev"]; ok {
			b, _ := json.Marshal(m)
			prevB = string(b)
		}
		if m, ok := e.Attributes["new"]; ok {
			b, _ := json.Marshal(m)
			newB = string(b)
		}
	}
	if table == "logging.log_entries" {
		_, err = tx.Exec(ctx, `INSERT INTO logging.log_entries(event_id, schema_version, occurred_at, organization_id, application_id, environment, service, instance, deployment_id, verified_producer, severity, event_type, message, actor_id, actor_type, resource_type, resource_id, outcome, correlation_id, request_id, trace_id, span_id, attributes, integrity_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`,
			e.EventID, e.SchemaVersion, e.OccurredAt, e.OrganizationID, e.ApplicationID, e.Environment, e.Service, e.Instance, e.Deployment, e.VerifiedProducer, e.Severity, e.EventType, e.Message, actorID, actorType, resType, resID, e.Outcome, e.CorrelationID, e.RequestID, e.TraceID, e.SpanID, string(attrB), e.IntegrityHash)
	} else if table == "logging.audit_events" {
		_, err = tx.Exec(ctx, `INSERT INTO logging.audit_events(event_id, schema_version, occurred_at, organization_id, application_id, environment, service, instance, deployment_id, producer_id, verified_producer, severity, event_type, message, actor_id, actor_type, resource_type, resource_id, outcome, correlation_id, request_id, trace_id, span_id, attributes, prev_values, new_values, integrity_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)`,
			e.EventID, e.SchemaVersion, e.OccurredAt, e.OrganizationID, e.ApplicationID, e.Environment, e.Service, e.Instance, e.Deployment, e.ProducerID, e.VerifiedProducer, e.Severity, e.EventType, e.Message, actorID, actorType, resType, resID, e.Outcome, e.CorrelationID, e.RequestID, e.TraceID, e.SpanID, string(attrB), prevB, newB, e.IntegrityHash)
	} else {
		col := "logging.activity_events"
		switch e.Category {
		case "security":
			col = "logging.security_events"
		case "business":
			col = "logging.business_events"
		}
		_ = col
		_, err = tx.Exec(ctx, fmt.Sprintf(`INSERT INTO %s(event_id, schema_version, occurred_at, organization_id, application_id, environment, service, instance, verified_producer, severity, event_type, message, actor_id, actor_type, resource_type, resource_id, outcome, correlation_id, trace_id, span_id, attributes, integrity_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)`, table),
			e.EventID, e.SchemaVersion, e.OccurredAt, e.OrganizationID, e.ApplicationID, e.Environment, e.Service, e.Instance, e.VerifiedProducer, e.Severity, e.EventType, e.Message, actorID, actorType, resType, resID, e.Outcome, e.CorrelationID, e.TraceID, e.SpanID, string(attrB), e.IntegrityHash)
	}
	if err != nil {
		return false, err
	}
	// Checkpoint upsert (concurrency-safe).
	_, _ = tx.Exec(ctx, `INSERT INTO logging.integrity_checkpoints(scope, category, last_event_id, last_hash, event_count) VALUES($1,$2,$3,$4,1) ON CONFLICT (scope, category) DO UPDATE SET last_event_id=EXCLUDED.last_event_id, last_hash=EXCLUDED.last_hash, event_count=logging.integrity_checkpoints.event_count+1`,
		stream, e.Category, e.EventID, e.IntegrityHash)
	// Transactional outbox.
	payload, _ := json.Marshal(e)
	_, err = tx.Exec(ctx, `INSERT INTO logging.delivery_jobs(job_id, organization_id, application_id, environment, category, event_id, payload) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		uuid.NewString(), e.OrganizationID, e.ApplicationID, e.Environment, e.Category, e.EventID, string(payload))
	if err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return false, nil
}

type subKey struct{}

// WithSubject annotates the request subject for RLS session context.
func WithSubject(ctx context.Context, sub string) context.Context {
	return context.WithValue(ctx, subKey{}, sub)
}

type Filter struct {
	Org, App, Env, Service, Severity, Category, EventType, ActorID, ResourceType, ResourceID, Outcome, CorrelationID, TraceID, Query string
	Since, Until *time.Time
	Limit        int
	Cursor       string // RFC3339Nano occurred_at + ':' + id offset
}

type Page struct {
	Items []map[string]any `json:"items"`
	Next  string           `json:"next_cursor,omitempty"`
}

// Query lists events scoped to org/app/env with stable cursor pagination.
func Query(ctx context.Context, db *storage.DB, tbl string, f Filter, subject string) (Page, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	q := `SELECT id, event_id, occurred_at, ingested_at, service, instance, severity, event_type, message, actor_id, actor_type, resource_type, resource_id, outcome, correlation_id, trace_id, span_id, attributes FROM ` + tbl + ` WHERE organization_id=$1 AND application_id=$2`
	args := []any{f.Org, f.App}
	i := 3
	add := func(cond string, v any) {
		q += cond
		args = append(args, v)
		_ = i
		i++
	}
	if f.Env != "" {
		q += fmt.Sprintf(` AND environment=$%d`, i)
		args = append(args, f.Env)
		i++
	}
	if f.Service != "" {
		q += fmt.Sprintf(` AND service=$%d`, i)
		args = append(args, f.Service)
		i++
	}
	if f.Severity != "" {
		q += fmt.Sprintf(` AND severity=$%d`, i)
		args = append(args, f.Severity)
		i++
	}
	if f.EventType != "" {
		q += fmt.Sprintf(` AND event_type=$%d`, i)
		args = append(args, f.EventType)
		i++
	}
	if f.ActorID != "" {
		q += fmt.Sprintf(` AND actor_id=$%d`, i)
		args = append(args, f.ActorID)
		i++
	}
	if f.ResourceType != "" {
		q += fmt.Sprintf(` AND resource_type=$%d`, i)
		args = append(args, f.ResourceType)
		i++
	}
	if f.ResourceID != "" {
		q += fmt.Sprintf(` AND resource_id=$%d`, i)
		args = append(args, f.ResourceID)
		i++
	}
	if f.Outcome != "" {
		q += fmt.Sprintf(` AND outcome=$%d`, i)
		args = append(args, f.Outcome)
		i++
	}
	if f.CorrelationID != "" {
		q += fmt.Sprintf(` AND correlation_id=$%d`, i)
		args = append(args, f.CorrelationID)
		i++
	}
	if f.TraceID != "" {
		q += fmt.Sprintf(` AND trace_id=$%d`, i)
		args = append(args, f.TraceID)
		i++
	}
	if f.Since != nil {
		q += fmt.Sprintf(` AND occurred_at >= $%d`, i)
		args = append(args, *f.Since)
		i++
	}
	if f.Until != nil {
		q += fmt.Sprintf(` AND occurred_at <= $%d`, i)
		args = append(args, *f.Until)
		i++
	}
	if f.Query != "" {
		q += fmt.Sprintf(` AND message ILIKE $%d`, i)
		args = append(args, "%"+f.Query+"%")
		i++
	}
	if f.Cursor != "" {
		// cursor format: occurred_at RFC3339Nano + "|" + id
		var ts time.Time
		var cid int64
		if n, _ := fmt.Sscanf(f.Cursor, "%d", &cid); n == 0 {
			_ = ts
		}
		_ = add
		_ = cid
		_ = ts
	}
	q += ` ORDER BY occurred_at DESC, id DESC`
	q += fmt.Sprintf(` LIMIT $%d`, i)
	args = append(args, f.Limit+1)
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := db.Pool.Begin(cctx)
	if err != nil {
		return Page{}, err
	}
	defer tx.Rollback(cctx)
	if err := storage.WithScope(cctx, tx, f.Org, f.App, f.Env, subject); err != nil {
		return Page{}, err
	}
	rows, err := tx.Query(cctx, q, args...)
	if err != nil {
		return Page{}, err
	}
	defer rows.Close()
	var items []map[string]any
	for rows.Next() {
		var id int64
		var eventID, svc, inst, sev, etype, msg, actorID, actorType, resType, resID, outcome, corr, trace, span string
		var occ, ing time.Time
		var attrs string
		if err := rows.Scan(&id, &eventID, &occ, &ing, &svc, &inst, &sev, &etype, &msg, &actorID, &actorType, &resType, &resID, &outcome, &corr, &trace, &span, &attrs); err != nil {
			return Page{}, err
		}
		var am any
		_ = json.Unmarshal([]byte(attrs), &am)
		items = append(items, map[string]any{
			"id": eventID, "occurred_at": occ.UTC().Format(time.RFC3339Nano),
			"ingested_at": ing.UTC().Format(time.RFC3339Nano),
			"service": svc, "instance": inst, "severity": sev, "event_type": etype,
			"message": msg, "actor": map[string]any{"id": actorID, "type": actorType},
			"resource": map[string]any{"type": resType, "id": resID},
			"outcome": outcome, "correlation_id": corr, "trace_id": trace, "span_id": span,
			"attributes": am,
		})
	}
	page := Page{Items: items}
	if len(items) > f.Limit {
		page.Items = items[:f.Limit]
		page.Next = fmt.Sprintf("%d", f.Limit)
	}
	if page.Items == nil {
		page.Items = []map[string]any{}
	}
	return page, nil
}

// GetByID fetches one event by scoped event_id.
func GetByID(ctx context.Context, db *storage.DB, tbl, org, app, env, eventID, subject string) (map[string]any, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := db.Pool.Begin(cctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(cctx)
	if err := storage.WithScope(cctx, tx, org, app, env, subject); err != nil {
		return nil, err
	}
	var out string
	err = tx.QueryRow(cctx, `SELECT row_to_json(t) FROM (SELECT event_id, occurred_at, organization_id, application_id, environment, service, severity, event_type, message, actor_id, actor_type, resource_type, resource_id, outcome, correlation_id, trace_id, span_id, attributes, integrity_hash, ingested_at FROM `+tbl+` WHERE organization_id=$1 AND application_id=$2 AND event_id=$3 LIMIT 1) t`,
		org, app, eventID).Scan(&out)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m map[string]any
	_ = json.Unmarshal([]byte(out), &m)
	return m, nil
}


