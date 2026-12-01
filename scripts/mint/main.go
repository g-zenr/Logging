// Dev-only token minter for local onboarding/testing. Refuses production.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

func main() {
	if os.Getenv("APP_ENV") == "production" {
		fmt.Println("refusing to mint in production")
		os.Exit(1)
	}
	sub := flag.String("sub", "dev-svc", "subject")
	orgs := flag.String("orgs", "org001", "comma-separated orgs")
	apps := flag.String("apps", "erp", "comma-separated apps")
	envs := flag.String("envs", "production", "comma-separated envs")
	perms := flag.String("perms", "all", "comma-separated permissions or 'all'")
	flag.Parse()
	secret := os.Getenv("TEST_AUTH_SECRET")
	if secret == "" {
		fmt.Println("TEST_AUTH_SECRET required")
		os.Exit(1)
	}
	all := []string{"logging:logs:write", "logging:logs:read", "logging:logs:export", "logging:activity:write", "logging:activity:read", "logging:activity:read:self", "logging:activity:export", "logging:audit:write", "logging:audit:read", "logging:audit:export", "logging:audit:integrity:verify", "logging:security:write", "logging:security:read", "logging:business:write", "logging:business:read", "logging:telemetry:write", "logging:metrics:read", "logging:traces:read", "logging:admin"}
	p := all
	if *perms != "all" {
		p = strings.Split(*perms, ",")
	}
	fx := &auth.TestFixture{Secret: secret}
	fmt.Println(fx.MintToken(auth.MintParams{Sub: *sub, Exp: time.Now().Add(2 * time.Hour),
		Permissions: p, Orgs: strings.Split(*orgs, ","), Apps: strings.Split(*apps, ","), Envs: strings.Split(*envs, ","), Kind: "access"}))
}
