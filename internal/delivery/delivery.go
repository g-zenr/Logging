// Package delivery implements the transactional outbox worker: concurrency-safe
// claiming (FOR UPDATE SKIP LOCKED), leases, backoff+jitter, DLQ, replay,
// archive to object storage interface, queue-age monitoring.
package delivery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math/rand"
	"time"

	"github.com/g-zenr/Logging/internal/storage"
)

type Status struct {
	Pending int64 `json:"pending"`
	Retry   int64 `json:"retry"`
	Dead    int64 `json:"dead_letters"`
	Oldest  string `json:"oldest_pending_at,omitempty"`
}

func GetStatus(ctx context.Context, db *storage.DB) (Status, error) {
	var s Status
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = db.Pool.QueryRow(cctx, `SELECT COUNT(*) FILTER (WHERE state='pending'), COUNT(*) FILTER (WHERE state='retry') FROM logging.delivery_jobs`).Scan(&s.Pending, &s.Retry)
	_ = db.Pool.QueryRow(cctx, `SELECT COUNT(*) FROM logging.dead_letters`).Scan(&s.Dead)
	var oldest *time.Time
	_ = db.Pool.QueryRow(cctx, `SELECT MIN(created_at) FROM logging.delivery_jobs WHERE state IN ('pending','retry')`).Scan(&oldest)
	if oldest != nil {
		s.Oldest = oldest.UTC().Format(time.RFC3339)
	}
	return s, nil
}

type Archiver interface {
	Archive(ctx context.Context, key string, data []byte) error
}

// ClaimBatch claims up to n jobs with a lease. Fair scheduling: ordered by
// next_attempt_at, grouped to prevent single-app starvation via per-app cap.
func ClaimBatch(ctx context.Context, db *storage.DB, owner string, n int, lease time.Duration, perAppCap int) ([]Job, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := db.Pool.Begin(cctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(cctx)
	rows, err := tx.Query(cctx, `
	  WITH ranked AS (
	    SELECT id, ROW_NUMBER() OVER (PARTITION BY organization_id, application_id ORDER BY next_attempt_at) rn,
	           job_id, organization_id, application_id, environment, category, event_id, payload, attempts
	    FROM logging.delivery_jobs WHERE state IN ('pending','retry') AND next_attempt_at <= now()
	  )
	  SELECT id, job_id, organization_id, application_id, environment, category, event_id, payload, attempts
	  FROM ranked WHERE rn <= $1 ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED`,
		perAppCap, n)
	if err != nil {
		return nil, err
	}
	var jobs []Job
	var ids []int64
	for rows.Next() {
		var j Job
		var payload string
		if err := rows.Scan(&j.ID, &j.JobID, &j.Org, &j.App, &j.Env, &j.Category, &j.EventID, &payload, &j.Attempts); err != nil {
			rows.Close()
			return nil, err
		}
		j.Payload = []byte(payload)
		jobs = append(jobs, j)
		ids = append(ids, j.ID)
	}
	rows.Close()
	if len(ids) == 0 {
		_ = tx.Commit(cctx)
		return nil, nil
	}
	_, err = tx.Exec(cctx, `UPDATE logging.delivery_jobs SET state='processing', lease_owner=$1, lease_expires_at=now()+($2::interval), updated_at=now() WHERE id = ANY($3)`,
		owner, fmt.Sprintf("%d seconds", int(lease.Seconds())), ids)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(cctx); err != nil {
		return nil, err
	}
	return jobs, nil
}

type Job struct {
	ID       int64
	JobID    string
	Org      string
	App      string
	Env      string
	Category string
	EventID  string
	Payload  []byte
	Attempts int
}

// Complete marks a job delivered (critical audit jobs may also archive).
func Complete(ctx context.Context, db *storage.DB, j Job, arch Archiver, archiveCritical bool) error {
	if archiveCritical && (j.Category == "audit" || j.Category == "security") && arch != nil {
		h := sha256.Sum256(j.Payload)
		key := fmt.Sprintf("%s/%s/%s/%s/%s.json", j.Org, j.App, j.Env, j.Category, j.EventID)
		_ = arch.Archive(ctx, key, j.Payload)
		_, _ = db.Pool.Exec(ctx, `INSERT INTO logging.archive_manifests(id, organization_id, application_id, environment, category, object_key, checksum, row_count) VALUES($1,$2,$3,$4,$5,$6,$7,1) ON CONFLICT (id) DO NOTHING`,
			j.JobID, j.Org, j.App, j.Env, j.Category, key, hex.EncodeToString(h[:]))
	}
	_, err := db.Pool.Exec(ctx, `DELETE FROM logging.delivery_jobs WHERE id=$1`, j.ID)
	return err
}

const maxAttempts = 10

// Fail schedules retry with exponential backoff+jitter, or dead-letters.
func Fail(ctx context.Context, db *storage.DB, j Job, reason string) error {
	if j.Attempts+1 >= maxAttempts {
		_, err := db.Pool.Exec(ctx, `WITH del AS (DELETE FROM logging.delivery_jobs WHERE id=$1 RETURNING job_id, organization_id, application_id, environment, category, event_id, payload)
		  INSERT INTO logging.dead_letters(job_id, organization_id, application_id, environment, category, event_id, payload, reason, attempts) SELECT job_id, organization_id, application_id, environment, category, event_id, payload, $2, $3 FROM del ON CONFLICT (job_id) DO NOTHING`,
			j.ID, reason, j.Attempts+1)
		slog.Warn("delivery dead-lettered", "job", j.JobID, "reason", reason)
		return err
	}
	backoff := time.Duration(1<<min(j.Attempts, 6)) * time.Second
	jitter := time.Duration(rand.Int63n(int64(time.Second)))
	_, err := db.Pool.Exec(ctx, `UPDATE logging.delivery_jobs SET state='retry', attempts=attempts+1, next_attempt_at=now()+($1::interval), last_error=$2, lease_owner='', updated_at=now() WHERE id=$3`,
		fmt.Sprintf("%d seconds", int((backoff+jitter).Seconds())), reason, j.ID)
	return err
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Replay moves a dead letter back to pending (audited by caller).
func Replay(ctx context.Context, db *storage.DB, deadID string) error {
	_, err := db.Pool.Exec(ctx, `WITH d AS (DELETE FROM logging.dead_letters WHERE job_id=$1 RETURNING job_id, organization_id, application_id, environment, category, event_id, payload, attempts)
	  INSERT INTO logging.delivery_jobs(job_id, organization_id, application_id, environment, category, event_id, payload, state, attempts, next_attempt_at) SELECT job_id, organization_id, application_id, environment, category, event_id, payload, 'pending', 0, now() FROM d`,
		deadID)
	return err
}
