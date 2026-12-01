// Package config loads environment-based configuration. Production fails closed:
// missing mandatory secrets cause startup errors, never silent fallbacks.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	AppEnv string
	LogLevel string
	HTTPAddr string

	DatabaseURL          string
	DatabaseMigrationURL string
	DBMaxConns           int32
	DBMinConns           int32
	DBConnectTimeout     time.Duration

	SSOIssuer       string
	SSOJWKSURL      string
	SSOAudience     string
	SSOClientID     string
	SSOAuthorizeURL string
	SSORequired     bool

	TestAuthEnabled bool
	TestAuthSecret  string

	LokiURL  string
	TempoURL string
	TempoOTLPURL string
	MimirURL string

	AlloyOTLPURL string

	S3Endpoint  string
	S3Bucket    string
	S3AccessKey string
	S3SecretKey string
	S3UseSSL    bool

	RetentionDestructive bool
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func Load() (*Config, error) {
	c := &Config{
		AppEnv:           getenv("APP_ENV", "development"),
		LogLevel:         strings.ToLower(getenv("LOG_LEVEL", "info")),
		HTTPAddr:         getenv("HTTP_ADDR", ":8081"),
		DatabaseURL:      os.Getenv("DATABASE_URL"),
		SSOIssuer:        os.Getenv("SSO_ISSUER"),
		SSOJWKSURL:       os.Getenv("SSO_JWKS_URL"),
		SSOAudience:      os.Getenv("SSO_AUDIENCE"),
		SSOClientID:      os.Getenv("SSO_CLIENT_ID"),
		SSOAuthorizeURL:  getenv("SSO_AUTHORIZE_URL", "http://localhost:8080/api/v1/authorize"),
		LokiURL:          getenv("LOKI_URL", "http://localhost:3210"),
		TempoURL:         getenv("TEMPO_URL", "http://localhost:3320"),
		TempoOTLPURL:     getenv("TEMPO_OTLP_URL", "http://localhost:4321"),
		MimirURL:         getenv("MIMIR_URL", "http://localhost:3340"),
		AlloyOTLPURL:     getenv("ALLOY_OTLP_URL", "http://localhost:4318"),
		S3Endpoint:       getenv("S3_ENDPOINT", "http://localhost:3360"),
		S3Bucket:         getenv("S3_BUCKET", "logging-archives"),
		S3AccessKey:      os.Getenv("S3_ACCESS_KEY"),
		S3SecretKey:      os.Getenv("S3_SECRET_KEY"),
	}
	c.DatabaseMigrationURL = os.Getenv("DATABASE_MIGRATION_URL")
	if c.DatabaseMigrationURL == "" {
		c.DatabaseMigrationURL = c.DatabaseURL
	}
	maxC, _ := strconv.Atoi(getenv("DATABASE_MAX_CONNECTIONS", "10"))
	minC, _ := strconv.Atoi(getenv("DATABASE_MIN_CONNECTIONS", "2"))
	c.DBMaxConns = int32(maxC)
	c.DBMinConns = int32(minC)
	d, err := time.ParseDuration(getenv("DATABASE_CONNECT_TIMEOUT", "10s"))
	if err != nil {
		return nil, fmt.Errorf("invalid DATABASE_CONNECT_TIMEOUT: %w", err)
	}
	c.DBConnectTimeout = d
	c.SSORequired = getenv("SSO_REQUIRED", "false") == "true"
	c.TestAuthEnabled = getenv("TEST_AUTH_ENABLED", "false") == "true"
	c.TestAuthSecret = os.Getenv("TEST_AUTH_SECRET")
	c.S3UseSSL = getenv("S3_USE_SSL", "false") == "true"
	c.RetentionDestructive = getenv("RETENTION_DESTRUCTIVE_ENABLED", "false") == "true"

	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) IsProduction() bool { return c.AppEnv == "production" }

func (c *Config) Validate() error {
	if c.IsProduction() {
		var missing []string
		if c.DatabaseURL == "" {
			missing = append(missing, "DATABASE_URL")
		}
		if c.SSOIssuer == "" {
			missing = append(missing, "SSO_ISSUER")
		}
		if c.SSOJWKSURL == "" {
			missing = append(missing, "SSO_JWKS_URL")
		}
		if c.SSOAudience == "" {
			missing = append(missing, "SSO_AUDIENCE")
		}
		if c.TestAuthEnabled {
			return errors.New("TEST_AUTH_ENABLED must never be true in production")
		}
		if len(missing) > 0 {
			return fmt.Errorf("production requires: %s", strings.Join(missing, ", "))
		}
		if _, err := url.ParseRequestURI(c.SSOJWKSURL); err != nil {
			return fmt.Errorf("invalid SSO_JWKS_URL: %w", err)
		}
		if !strings.HasPrefix(c.DatabaseURL, "postgres") {
			return errors.New("DATABASE_URL must be a postgres URL")
		}
		// Require TLS in production unless an explicit pooler exception is documented.
		if strings.Contains(c.DatabaseURL, "sslmode=disable") {
			return errors.New("production DATABASE_URL must not use sslmode=disable")
		}
	}
	if c.TestAuthEnabled && c.TestAuthSecret == "" && !c.IsProduction() {
		c.TestAuthSecret = "test-only-default-insecure"
	}
	return nil
}
