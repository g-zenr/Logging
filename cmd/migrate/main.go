// Command migrate applies goose migrations (embedded) using the migration URL.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log/slog"
	"os"

	"github.com/pressly/goose/v3"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/g-zenr/Logging/internal/config"
)

func main() {
	os.Exit(run())
}

func run() int {
	cmd := flag.String("command", "up", "goose command: up|down|status|version")
	flag.Parse()
	cfg, err := config.Load()
	if err != nil {
		slog.Error("config failed", "err", err)
		return 1
	}
	url := cfg.DatabaseMigrationURL
	if url == "" {
		url = cfg.DatabaseURL
	}
	if url == "" {
		slog.Error("DATABASE_URL / DATABASE_MIGRATION_URL required")
		return 1
	}
	sqlDB, err := sql.Open("pgx", url)
	if err != nil {
		slog.Error("open failed", "err", err)
		return 1
	}
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		slog.Error("dialect", "err", err)
		return 1
	}
	ctx := context.Background()
	switch *cmd {
	case "up":
		if err := goose.UpContext(ctx, sqlDB, "migrations"); err != nil {
			slog.Error("migrate up failed", "err", err)
			return 1
		}
	case "status":
		if err := goose.StatusContext(ctx, sqlDB, "migrations"); err != nil {
			slog.Error("status failed", "err", err)
			return 1
		}
	case "version":
		v, err := goose.GetDBVersionContext(ctx, sqlDB)
		if err != nil {
			slog.Error("version failed", "err", err)
			return 1
		}
		fmt.Println(v)
	default:
		slog.Error("unknown command")
		return 1
	}
	return 0
}
