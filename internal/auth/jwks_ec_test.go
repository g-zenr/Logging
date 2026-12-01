package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/g-zenr/Logging/internal/auth"
)

// Regression test for the missing-curve EC bug found via live Supabase JWKS:
// JWKS EC keys must carry their curve, and a correctly-signed ES256 token
// must validate positively.
func TestECJWKSPositive(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(n *big.Int, size int) string {
		b := n.Bytes()
		if len(b) < size {
			pad := make([]byte, size-len(b))
			b = append(pad, b...)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	doc := map[string]any{"keys": []any{map[string]any{
		"kty": "EC", "kid": "test-ec-1", "alg": "ES256", "crv": "P-256",
		"x": b64(key.X, 32), "y": b64(key.Y, 32),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()
	v, err := auth.NewJWKSValidator(auth.JWKSConfig{
		Issuer: "https://issuer.example", Audience: "logging",
		JWKSURL: srv.URL, AllowedAlgs: []string{"ES256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": "https://issuer.example", "sub": "u-ec", "aud": "logging",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
	})
	tok.Header["kid"] = "test-ec-1"
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := v.Validate(context.Background(), signed)
	if err != nil {
		t.Fatalf("valid ES256 token rejected: %v", err)
	}
	if cl.Subject != "u-ec" {
		t.Fatalf("subject %q", cl.Subject)
	}
}

func TestECJWKSOffCurveRejected(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// x=1 is not on P-256 with the real y: must fail closed, never panic.
	doc := map[string]any{"keys": []any{map[string]any{
		"kty": "EC", "kid": "bad-ec-1", "alg": "ES256", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString([]byte{1}),
		"y": base64.RawURLEncoding.EncodeToString(key.Y.Bytes()),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()
	v, err := auth.NewJWKSValidator(auth.JWKSConfig{
		Issuer: "https://issuer.example", Audience: "logging",
		JWKSURL: srv.URL, AllowedAlgs: []string{"ES256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss": "https://issuer.example", "sub": "u-ec", "aud": "logging",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
	})
	tok.Header["kid"] = "bad-ec-1"
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(context.Background(), signed); err == nil {
		t.Fatal("off-curve key accepted")
	}
}
