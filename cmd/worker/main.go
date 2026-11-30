// Command worker runs durable outbox delivery with graceful shutdown.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/g-zenr/Logging/internal/config"
	"github.com/g-zenr/Logging/internal/storage"
	"github.com/g-zenr/Logging/internal/worker"
)

func main() {
	os.Exit(run())
}

func run() int {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("config failed", "err", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.DBConnectTimeout)
	defer cancel()
	db, err := storage.Connect(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, cfg.DBConnectTimeout)
	if err != nil {
		slog.Error("database connect failed", "err", err)
		return 1
	}
	defer db.Close()
	w := &worker.Worker{DB: db, Archiver: worker.NoopArchiver{}, Log: slog.Default(), Owner: "worker-1"}
	rctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := w.Run(rctx); err != nil && err != context.Canceled {
		slog.Error("worker exited", "err", err)
	}
	return 0
}
