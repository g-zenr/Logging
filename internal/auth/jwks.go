// Package auth — JWKSValidator validates Supabase Auth (or any OIDC) RS256/ES256
// access tokens with issuer/audience/expiry/nbf checks, alg allowlist,
// key rotation via cached JWKS, and ID-token rejection.
package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type JWKSConfig struct {
	Issuer       string
	Audience    string
	JWKSURL     string
	AllowedAlgs []string
	HTTPClient  *http.Client
	CacheTTL    time.Duration
}

type jwksDoc struct {
	Keys []jwksKey `json:"keys"`
}
type jwksKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type JWKSValidator struct {
	cfg   JWKSConfig
	mu    sync.RWMutex
	keys  map[string]any
	exp   time.Time
	allow map[string]bool
}

func NewJWKSValidator(cfg JWKSConfig) (*JWKSValidator, error) {
	if cfg.Issuer == "" || cfg.JWKSURL == "" {
		return nil, errors.New("auth: issuer and JWKS URL required")
	}
	if len(cfg.AllowedAlgs) == 0 {
		cfg.AllowedAlgs = []string{"RS256", "ES256"}
	}
	for _, a := range cfg.AllowedAlgs {
		if a == "none" {
			return nil, errors.New("auth: 'none' algorithm forbidden")
		}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = 10 * time.Minute
	}
	allow := map[string]bool{}
	for _, a := range cfg.AllowedAlgs {
		allow[a] = true
	}
	return &JWKSValidator{cfg: cfg, keys: map[string]any{}, allow: allow}, nil
}

func (v *JWKSValidator) Validate(ctx context.Context, raw string) (Claims, error) {
	if raw == "" {
		return Claims{}, ErrInvalidToken
	}
	// Peek header for alg/kid before verification (alg confusion defense: allowlist).
	parser := jwt.NewParser(jwt.WithValidMethods(v.cfg.AllowedAlgs))
	_ = parser
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	segs := strings.Split(raw, ".")
	if len(segs) != 3 {
		return Claims{}, ErrInvalidToken
	}
	hb, err := base64.RawURLEncoding.DecodeString(segs[0])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return Claims{}, ErrInvalidToken
	}
	if !v.allow[header.Alg] {
		return Claims{}, fmt.Errorf("%w: algorithm not allowed", ErrInvalidToken)
	}
	key, err := v.keyFor(ctx, header.Kid)
	if err != nil {
		return Claims{}, err
	}
	token, err := jwt.Parse(raw, func(t *jwt.Token) (any, error) {
		if !v.allow[t.Method.Alg()] {
			return nil, ErrInvalidToken
		}
		return key, nil
	}, jwt.WithIssuer(v.cfg.Issuer), jwt.WithValidMethods(v.cfg.AllowedAlgs))
	if err != nil || !token.Valid {
		return Claims{}, ErrInvalidToken
	}
	mc, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return Claims{}, ErrInvalidToken
	}
	// Reject ID tokens: Supabase/JWT `token_use` or explicit `typ`/purpose.
	if tu, _ := mc["token_use"].(string); tu == "id" {
		return Claims{}, errors.New("auth: ID tokens rejected as API credentials")
	}
	if tp, _ := mc["typ"].(string); strings.EqualFold(tp, "id") {
		return Claims{}, errors.New("auth: ID tokens rejected as API credentials")
	}
	exp, _ := mc.GetExpirationTime()
	iat, _ := mc.GetIssuedAt()
	nbf, _ := mc.GetNotBefore()
	now := time.Now()
	if exp == nil || now.After(exp.Time) {
		return Claims{}, ErrInvalidToken
	}
	if nbf != nil && now.Before(nbf.Time) {
		return Claims{}, ErrInvalidToken
	}
	iss, _ := mc.GetIssuer()
	if iss != v.cfg.Issuer {
		return Claims{}, ErrInvalidToken
	}
	if v.cfg.Audience != "" {
		aud, _ := mc.GetAudience()
		found := false
		for _, a := range aud {
			if a == v.cfg.Audience {
				found = true
			}
		}
		if !found {
			return Claims{}, ErrInvalidToken
		}
	}
	sub, _ := mc.GetSubject()
	if sub == "" {
		return Claims{}, ErrInvalidToken
	}
	out := Claims{
		Subject: sub, Issuer: iss, ExpiresAt: exp.Time, TokenKind: KindAccess,
	}
	if iat != nil {
		out.IssuedAt = iat.Time
	}
	if nbf != nil {
		out.NotBefore = nbf.Time
	}
	if aud, _ := mc.GetAudience(); len(aud) > 0 {
		out.Audience = []string(aud)
	}
	out.ClientID, _ = mc["azp"].(string)
	if out.ClientID == "" {
		out.ClientID, _ = mc["client_id"].(string)
	}
	out.ActorType, _ = mc["actor_type"].(string)
	if out.ActorType == "" {
		out.ActorType = "user"
	}
	out.Email, _ = mc["email"].(string)
	out.Permissions = strSlice(mc["permissions"])
	out.Orgs = strSlice(mc["orgs"])
	if o, _ := mc["org_id"].(string); o != "" {
		out.Orgs = append(out.Orgs, o)
	}
	out.Apps = strSlice(mc["apps"])
	out.Envs = strSlice(mc["envs"])
	return out, nil
}

func strSlice(v any) []string {
	switch t := v.(type) {
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	case string:
		if t != "" {
			return []string{t}
		}
	}
	return nil
}

func (v *JWKSValidator) keyFor(ctx context.Context, kid string) (any, error) {
	v.mu.RLock()
	k, ok := v.keys[kid]
	exp := v.exp
	v.mu.RUnlock()
	if ok && time.Now().Before(exp) {
		return k, nil
	}
	if err := v.refresh(ctx); err != nil {
		return nil, err
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok = v.keys[kid]
	if !ok {
		// Key rotation: unknown kid after refresh → reject (no stale bypass).
		return nil, ErrInvalidToken
	}
	return k, nil
}

func (v *JWKSValidator) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.JWKSURL, nil)
	if err != nil {
		return err
	}
	resp, err := v.cfg.HTTPClient.Do(req)
	if err != nil {
		return ErrInvalidToken
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ErrInvalidToken
	}
	var doc jwksDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return ErrInvalidToken
	}
	keys := map[string]any{}
	for _, k := range doc.Keys {
		pk, err := publicKey(k)
		if err != nil {
			continue
		}
		keys[k.Kid] = pk
	}
	v.mu.Lock()
	v.keys = keys
	v.exp = time.Now().Add(v.cfg.CacheTTL)
	v.mu.Unlock()
	return nil
}

// RefreshKeys reloads the JWKS (key rotation). Exported for health checks and
// contract tests; production validation calls it lazily via keyFor.
func (v *JWKSValidator) RefreshKeys(ctx context.Context) error {
	return v.refresh(ctx)
}

func publicKey(k jwksKey) (any, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, err
		}
		e := 0
		for _, b := range eb {
			e = e<<8 + int(b)
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
		yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil {
			return nil, errors.New("bad EC key")
		}
		x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("EC key not on curve")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	}
	return nil, fmt.Errorf("unsupported kty %s", k.Kty)
}


