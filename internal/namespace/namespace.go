// Package namespace enforces the mandatory hierarchy:
// Organization -> Application -> Environment -> Service -> Instance -> Event.
package namespace

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

var validEnvs = map[string]bool{"development": true, "staging": true, "uat": true, "production": true, "prod": true, "dev": true}

type Scope struct {
	OrganizationID string
	ApplicationID  string
	Environment    string
	Service        string
	Instance       string
	Deployment     string
	Producer       string
	ActorID        string
}

func NormalizeEnv(e string) string {
	e = strings.ToLower(strings.TrimSpace(e))
	switch e {
	case "prod":
		return "production"
	case "dev":
		return "development"
	}
	return e
}

func ValidateID(name, v string, required bool) error {
	if v == "" {
		if required {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}
	if !idRe.MatchString(strings.ToLower(v)) {
		return fmt.Errorf("%s %q invalid: lowercase alnum [._-], max 64", name, v)
	}
	return nil
}

func (s Scope) Validate(requireService bool) error {
	if err := ValidateID("organization_id", s.OrganizationID, true); err != nil {
		return err
	}
	if err := ValidateID("application_id", s.ApplicationID, true); err != nil {
		return err
	}
	env := NormalizeEnv(s.Environment)
	if env == "" {
		return errors.New("environment is required")
	}
	if !validEnvs[env] {
		return fmt.Errorf("environment %q not allowed", s.Environment)
	}
	if requireService {
		if err := ValidateID("service", s.Service, true); err != nil {
			return err
		}
	} else if err := ValidateID("service", s.Service, false); err != nil {
		return err
	}
	if err := ValidateID("instance", s.Instance, false); err != nil {
		return err
	}
	if err := ValidateID("deployment", s.Deployment, false); err != nil {
		return err
	}
	return nil
}

// TenantID maps org/app/env to a collision-resistant backend tenant string
// for Loki/Tempo/Mimir routing. Only [a-z0-9-] are emitted because Loki
// rejects '|' (multiple org IDs) and similar separators. The gateway
// injects this; clients must never supply it (untrusted X-Scope-OrgID
// headers are stripped).
func (s Scope) TenantID() string {
	return sanitize(s.OrganizationID) + "-" + sanitize(s.ApplicationID) + "-" + sanitize(NormalizeEnv(s.Environment))
}

func sanitize(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	var b strings.Builder
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "unknown"
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func (s Scope) Key() string { return s.TenantID() }
