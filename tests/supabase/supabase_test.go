// Supabase connectivity probe (no credentials; TCP + hostname resolution only).
// Never attempts authentication. Run: RUN_SUPABASE_PROBE=1 go test ./tests/supabase/
package supabase

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestSupabaseReachability(t *testing.T) {
	if os.Getenv("RUN_SUPABASE_PROBE") == "" {
		t.Skip("RUN_SUPABASE_PROBE not set")
	}
	host := "db.zfxkqxobxpvxpsxsynka.supabase.co:5432"
	ips, err := net.DefaultResolver.LookupHost(t.Context(), "db.zfxkqxobxpvxpsxsynka.supabase.co")
	if err != nil {
		t.Fatalf("DNS failed: %v", err)
	}
	t.Logf("DNS OK: %v", ips)
	d := net.Dialer{Timeout: 10 * time.Second}
	c, err := d.DialContext(t.Context(), "tcp", host)
	if err != nil {
		t.Fatalf("TCP failed: %v", err)
	}
	defer c.Close()
	t.Log("TCP_OK (no credentials used; TLS verify-full + auth require operator-supplied DATABASE_URL)")
}
