// Command api starts the authenticated Logging gateway.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
	"github.com/g-zenr/Logging/internal/config"
	"github.com/g-zenr/Logging/internal/httpapi"
	"github.com/g-zenr/Logging/internal/storage"
	"github.com/g-zenr/Logging/internal/telemetry"
)

var version = "0.1.0"

func main() {
	os.Exit(run())
}

func run() int {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("config failed", "err", err)
		return 1
	}
	if cfg.TestAuthEnabled && cfg.IsProduction() {
		slog.Error("TEST_AUTH_ENABLED forbidden in production")
		return 1
	}
	shutdown, _ := telemetry.Setup("logging-api")
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = shutdown(ctx)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), cfg.DBConnectTimeout)
	defer cancel()
	db, err := storage.Connect(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBMinConns, cfg.DBConnectTimeout)
	if err != nil {
		slog.Error("database connect failed", "err", err)
		return 1
	}
	defer db.Close()

	var v auth.Validator
	if cfg.TestAuthEnabled {
		v = &auth.TestFixture{Secret: cfg.TestAuthSecret, Issuer: cfg.SSOIssuer}
		slog.Warn("test auth fixture enabled (non-production only)")
	} else if cfg.SSOJWKSURL != "" {
		jv, err := auth.NewJWKSValidator(auth.JWKSConfig{Issuer: cfg.SSOIssuer, Audience: cfg.SSOAudience, JWKSURL: cfg.SSOJWKSURL})
		if err != nil {
			slog.Error("jwks validator failed", "err", err)
			return 1
		}
		v = jv
	} else if !cfg.SSORequired {
		v = &auth.TestFixture{Secret: "dev-only", Issuer: cfg.SSOIssuer}
		slog.Warn("no JWKS configured; using dev fixture (SSO_REQUIRED=false)")
	} else {
		slog.Error("SSO_REQUIRED=true but no JWKS configured")
		return 1
	}

	srv := httpapi.New(cfg, db, v, version)
	httpSrv := &http.Server{Addr: cfg.HTTPAddr, Handler: srv.Router(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		slog.Info("logging api listening", "addr", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("listen failed", "err", err)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	sctx, scancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer scancel()
	_ = httpSrv.Shutdown(sctx)
	return 0
}
