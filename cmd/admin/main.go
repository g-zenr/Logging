// Command admin provides operator utilities: onboarding validation,
// integrity verification, retention dry-run. Never modifies SSO.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"gopkg.in/yaml.v3"
	"github.com/g-zenr/Logging/internal/config"
	"github.com/g-zenr/Logging/internal/storage"
)

func main() { os.Exit(run()) }

func run() int {
	var cmdStr string
	flag.StringVar(&cmdStr, "command", "help", "validate-onboarding|integrity-verify|retention-dry-run|health")
	file := flag.String("file", "", "onboarding yaml file")
	flag.Parse()
	switch cmdStr {
	case "validate-onboarding":
		return validateOnboarding(*file)
	case "integrity-verify":
		return integrityVerify()
	case "retention-dry-run":
		return retentionDryRun()
	case "health":
		return healthCheck()
	default:
		fmt.Println("commands: validate-onboarding -file <yaml> | integrity-verify | retention-dry-run | health")
		return 0
	}
}

type Onboarding struct {
	Application struct {
		ID          string `yaml:"id"`
		DisplayName string `yaml:"display_name" json:"display_name"`
	} `yaml:"application"`
	Environments []string `yaml:"environments"`
	Authentication struct {
		Authority         string `yaml:"authority"`
		ResourceAudience  string `yaml:"resource_audience"`
		ClientReference   string `yaml:"client_reference"`
	} `yaml:"authentication"`
	Logging struct {
		ApplicationLogs bool `yaml:"application_logs"`
		AuditEvents     bool `yaml:"audit_events"`
		ActivityEvents  bool `yaml:"activity_events"`
		SecurityEvents  bool `yaml:"security_events"`
		BusinessEvents  bool `yaml:"business_events"`
	} `yaml:"logging"`
	Retention struct {
		ApplicationDays int `yaml:"application_days"`
		ActivityDays    int `yaml:"activity_days"`
		AuditDays       int `yaml:"audit_days"`
		SecurityDays    int `yaml:"security_days"`
	} `yaml:"retention"`
}

func validateOnboarding(path string) int {
	if path == "" {
		slog.Error("file required")
		return 1
	}
	b, err := os.ReadFile(path)
	if err != nil {
		slog.Error("read failed", "err", err)
		return 1
	}
	var o Onboarding
	if err := yaml.Unmarshal(b, &o); err != nil {
		slog.Error("invalid yaml", "err", err)
		return 1
	}
	var problems []string
	if o.Application.ID == "" {
		problems = append(problems, "application.id required (immutable)")
	}
	if len(o.Environments) == 0 {
		problems = append(problems, "at least one environment required")
	}
	if o.Authentication.Authority != "sso" {
		problems = append(problems, "authentication.authority must be 'sso'")
	}
	if len(problems) > 0 {
		for _, p := range problems {
			slog.Error("invalid", "problem", p)
		}
		return 1
	}
	out, _ := json.MarshalIndent(o, "", "  ")
	fmt.Println(string(out))
	fmt.Println("ONBOARDING VALID")
	return 0
}

func integrityVerify() int {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("config", "err", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	db, err := storage.Connect(ctx, cfg.DatabaseURL, 2, 1, 10*time.Second)
	if err != nil {
		slog.Error("connect", "err", err)
		return 1
	}
	defer db.Close()
	rows, err := db.Pool.Query(ctx, `SELECT scope, category, last_event_id, event_count FROM logging.integrity_checkpoints ORDER BY scope, category`)
	if err != nil {
		slog.Error("query", "err", err)
		return 1
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var s, c, e string
		var k int64
		_ = rows.Scan(&s, &c, &e, &k)
		fmt.Printf("%s %s head=%s count=%d\n", s, c, e, k)
		n++
	}
	fmt.Printf("CHECKPOINTS=%d\n", n)
	return 0
}

func retentionDryRun() int {
	fmt.Println("use POST /v1/retention/dry-run (scoped, audited); destructive execution requires RETENTION_DESTRUCTIVE_ENABLED=true")
	return 0
}

func healthCheck() int {
	url := os.Getenv("HTTP_HEALTH_URL")
	if url == "" {
		url = "http://localhost:8081/health/live"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 1
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}
