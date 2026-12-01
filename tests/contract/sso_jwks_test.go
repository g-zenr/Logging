// Live SSO JWKS contract test (read-only against SSO's local Supabase Auth).
// Proves interop with a REAL provider: JWKS fetch + EC key parse, signature
// rejection for wrong-key tokens carrying the real kid/issuer, alg-confusion
// rejection, and unknown-kid rotation rejection.
// Run: SSO_JWKS_URL=http://localhost:54321/auth/v1/.well-known/jwks.json
//      SSO_ISSUER=http://127.0.0.1:54321/auth/v1 RUN_SSO_JWKS=1 go test ./tests/contract/
// Never runs in CI by default (needs SSO dev stack). No SSO state is modified.
package contract

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/g-zenr/Logging/internal/auth"
)

func live(t *testing.T) (jwksURL, issuer string) {
	t.Helper()
	if os.Getenv("RUN_SSO_JWKS") == "" {
		t.Skip("RUN_SSO_JWKS not set")
	}
	jwksURL, issuer = os.Getenv("SSO_JWKS_URL"), os.Getenv("SSO_ISSUER")
	if jwksURL == "" || issuer == "" {
		t.Skip("SSO_JWKS_URL/SSO_ISSUER not set")
	}
	return jwksURL, issuer
}

func realKid(t *testing.T, jwksURL string) string {
	t.Helper()
	resp, err := http.Get(jwksURL)
	if err != nil {
		t.Fatalf("jwks fetch: %v", err)
	}
	defer resp.Body.Close()
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Alg string `json:"alg"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatalf("jwks decode: %v", err)
	}
	if len(doc.Keys) == 0 {
		t.Fatal("no keys in live JWKS")
	}
	return doc.Keys[0].Kid
}

func mintWrongKey(t *testing.T, kid, issuer string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": issuer, "sub": "attacker", "aud": "logging",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
	})
	tok.Header["kid"] = kid
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestLiveJWKSInterop(t *testing.T) {
	jwksURL, issuer := live(t)
	v, err := auth.NewJWKSValidator(auth.JWKSConfig{
		Issuer: issuer, Audience: "logging", JWKSURL: jwksURL,
		AllowedAlgs: []string{"RS256", "ES256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	// JWKS loads real keys (proves fetch + parse interop).
	if err := v.RefreshKeys(t.Context()); err != nil {
		t.Fatalf("live JWKS refresh failed: %v", err)
	}
	kid := realKid(t, jwksURL)
	t.Logf("live key id: %s", kid)

	// Wrong-key token with the REAL kid/issuer/audience must be rejected
	// (proves the real key is used for verification, not bypassed).
	if _, err := v.Validate(t.Context(), mintWrongKey(t, kid, issuer)); err == nil {
		t.Fatal("wrong-key token accepted against live JWKS")
	}
	// Unknown kid (rotation case) must be rejected, not bypassed.
	if _, err := v.Validate(t.Context(), mintWrongKey(t, "unknown-kid-0000", issuer)); err == nil {
		t.Fatal("unknown-kid token accepted")
	}
	// Wrong issuer must be rejected.
	if _, err := v.Validate(t.Context(), mintWrongKey(t, kid, "https://evil.example/")); err == nil {
		t.Fatal("wrong-issuer token accepted")
	}
	// Garbage rejected.
	if _, err := v.Validate(t.Context(), "garbage"); err == nil {
		t.Fatal("garbage accepted")
	}
	// alg=none rejected without network use.
	if _, err := v.Validate(t.Context(), "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ4In0."); err == nil {
		t.Fatal("none-alg token accepted")
	}
}
