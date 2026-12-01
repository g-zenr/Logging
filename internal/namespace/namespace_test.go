package namespace

import (
	"strings"
	"testing"
)

func TestTenantIDSanitized(t *testing.T) {
	s := Scope{OrganizationID: "Org001", ApplicationID: "ERP", Environment: "production"}
	if got := s.TenantID(); got != "org001-erp-production" {
		t.Fatalf("got %q", got)
	}
	// Separators rejected by Loki must not appear.
	s2 := Scope{OrganizationID: "o|1", ApplicationID: "a/b", Environment: "dev"}
	if strings.ContainsAny(s2.TenantID(), "|/:") {
		t.Fatalf("unsafe tenant %q", s2.TenantID())
	}
	// Distinct scopes map to distinct tenants.
	a := Scope{OrganizationID: "org001", ApplicationID: "erp", Environment: "production"}.TenantID()
	b := Scope{OrganizationID: "org001", ApplicationID: "hris", Environment: "production"}.TenantID()
	c := Scope{OrganizationID: "org001", ApplicationID: "erp", Environment: "development"}.TenantID()
	d := Scope{OrganizationID: "org002", ApplicationID: "erp", Environment: "production"}.TenantID()
	if a == b || a == c || a == d {
		t.Fatalf("tenant collision: %q %q %q %q", a, b, c, d)
	}
}
