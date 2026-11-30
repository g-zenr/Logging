// Package storage owns PostgreSQL access: pooling, tx helpers, security
// context (transaction-local scope for RLS), and query timeouts.
package storage

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type DB struct {
	Pool *pgxpool.Pool
}

func Connect(ctx context.Context, url string, maxConns, minConns int32, timeout time.Duration) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	cfg.MaxConns = maxConns
	cfg.MinConns = minConns
	cfg.ConnConfig.ConnectTimeout = timeout
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := pool.Ping(pctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &DB{Pool: pool}, nil
}

func (d *DB) Close() { d.Pool.Close() }

// WithScope sets transaction-local RLS context. Must be called at the start
// of every request transaction; pooled connections cannot leak context
// because settings are LOCAL to the transaction.
func WithScope(ctx context.Context, tx pgx.Tx, org, app, env, subject string) error {
	_, err := tx.Exec(ctx, `SELECT set_config('logging.org_id', $1, true), set_config('logging.app_id', $2, true), set_config('logging.env', $3, true), set_config('logging.subject', $4, true)`, org, app, env, subject)
	return err
}

func QueryTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}
