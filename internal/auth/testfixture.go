package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// TestFixture is a test-only HMAC validator. It MUST never be enabled in
// production (enforced at startup in httpapi middleware).
type TestFixture struct {
	Secret string
	Issuer string
}

type testPayload struct {
	Sub         string   `json:"sub"`
	Iss         string   `json:"iss"`
	Exp         int64    `json:"exp"`
	Iat         int64    `json:"iat"`
	Aud         []string `json:"aud"`
	ClientID    string   `json:"client_id"`
	ActorType   string   `json:"actor_type"`
	Permissions []string `json:"permissions"`
	Orgs        []string `json:"orgs"`
	Apps        []string `json:"apps"`
	Envs        []string `json:"envs"`
	Kind        string   `json:"kind"`
}

func (t *TestFixture) Validate(_ context.Context, raw string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		return Claims{}, ErrInvalidToken
	}
	payloadB, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	mac := hmac.New(sha256.New, []byte(t.Secret))
	mac.Write([]byte(parts[0]))
	if !hmac.Equal(mac.Sum(nil), sig) {
		return Claims{}, ErrInvalidToken
	}
	var p testPayload
	if err := json.Unmarshal(payloadB, &p); err != nil {
		return Claims{}, ErrInvalidToken
	}
	now := time.Now()
	if p.Exp == 0 || now.Unix() > p.Exp {
		return Claims{}, ErrInvalidToken
	}
	if t.Issuer != "" && p.Iss != "" && p.Iss != t.Issuer {
		return Claims{}, ErrInvalidToken
	}
	if p.Kind == string(KindID) || p.Kind == "id_token" {
		return Claims{}, errors.New("auth: ID tokens rejected as API credentials")
	}
	return Claims{
		Subject: p.Sub, Issuer: p.Iss,
		ExpiresAt: time.Unix(p.Exp, 0), IssuedAt: time.Unix(p.Iat, 0),
		Audience: p.Aud, ClientID: p.ClientID, ActorType: p.ActorType,
		Permissions: p.Permissions, Orgs: p.Orgs, Apps: p.Apps, Envs: p.Envs,
		TokenKind: KindAccess,
	}, nil
}

// MintParams are exported mint parameters for tests outside package auth.
type MintParams struct {
	Sub, Iss, Kind, ClientID, ActorType string
	Exp, Iat                             time.Time
	Aud, Permissions, Orgs, Apps, Envs   []string
}

// MintToken mints a test-only token from exported params.
func (t *TestFixture) MintToken(p MintParams) string {
	iss := p.Iss
	if iss == "" {
		iss = t.Issuer
	}
	exp := p.Exp
	if exp.IsZero() {
		exp = time.Now().Add(time.Hour)
	}
	iat := p.Iat
	if iat.IsZero() {
		iat = time.Now()
	}
	kind := p.Kind
	if kind == "" {
		kind = "access"
	}
	return t.Mint(testPayload{
		Sub: p.Sub, Iss: iss, Exp: exp.Unix(), Iat: iat.Unix(), Aud: p.Aud,
		ClientID: p.ClientID, ActorType: p.ActorType, Permissions: p.Permissions,
		Orgs: p.Orgs, Apps: p.Apps, Envs: p.Envs, Kind: kind,
	})
}
// Mint creates a test-only token for integration tests.
func (t *TestFixture) Mint(p testPayload) string {
	if p.Iss == "" {
		p.Iss = t.Issuer
	}
	b, _ := json.Marshal(p)
	body := base64.RawURLEncoding.EncodeToString(b)
	mac := hmac.New(sha256.New, []byte(t.Secret))
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
