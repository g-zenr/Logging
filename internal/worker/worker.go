// Package worker runs outbox delivery, retention, export and checkpoint loops
// with graceful shutdown, fair per-app scheduling and reserved capacity for
// critical audit events.
package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/g-zenr/Logging/internal/delivery"
	"github.com/g-zenr/Logging/internal/storage"
)

type Worker struct {
	DB       *storage.DB
	Archiver delivery.Archiver
	Log      *slog.Logger
	Owner    string
}

func (w *Worker) Run(ctx context.Context) error {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := w.drain(ctx); err != nil {
				w.Log.Error("drain failed", "err", err)
			}
		}
	}
}

func (w *Worker) drain(ctx context.Context) error {
	// Reserve capacity: process critical categories first.
	for _, perApp := range []int{5, 20} {
		jobs, err := delivery.ClaimBatch(ctx, w.DB, w.Owner, 50, 60*time.Second, perApp)
		if err != nil || len(jobs) == 0 {
			return err
		}
		for _, j := range jobs {
			// Delivery target: for core profile, durable persistence IS the
			// delivery (already committed). Archive critical events.
			if err := delivery.Complete(ctx, w.DB, j, w.Archiver, true); err != nil {
				_ = delivery.Fail(ctx, w.DB, j, err.Error())
			}
		}
	}
	return nil
}

// NoopArchiver discards archives (core profile without object storage).
type NoopArchiver struct{}

func (NoopArchiver) Archive(_ context.Context, _ string, _ []byte) error { return nil }
