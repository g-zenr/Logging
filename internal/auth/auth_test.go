package auth_test

import (
	"context"
	"testing"
	"time"

	"github.com/g-zenr/Logging/internal/auth"
)

func fixture() *auth.TestFixture {
	return &auth.TestFixture{Secret: "test-secret", Issuer: "https://test.supabase.co/auth/v1"}
}

func TestValidAccessToken(t *testing.T) {
	f := fixture()
	tok := f.Mint(struct {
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
	}{Sub: "u1", Exp: time.Now().Add(time.Hour).Unix(), Permissions: []string{"logging:audit:read"}, Orgs: []string{"org1"}, Apps: []string{"erp"}, Kind: "access"})
	cl, err := f.Validate(context.Background(), tok)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if cl.Subject != "u1" || !cl.HasPermission("logging:audit:read") {
		t.Fatal("claims mismatch")
	}
}

func TestExpiredRejected(t *testing.T) {
	f := fixture()
	tok := f.Mint(struct {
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
	}{Sub: "u1", Exp: time.Now().Add(-time.Hour).Unix(), Kind: "access"})
	if _, err := f.Validate(context.Background(), tok); err == nil {
		t.Fatal("expired token accepted")
	}
}

func TestIDTokenRejected(t *testing.T) {
	f := fixture()
	tok := f.Mint(struct {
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
	}{Sub: "u1", Exp: time.Now().Add(time.Hour).Unix(), Kind: "id_token"})
	if _, err := f.Validate(context.Background(), tok); err == nil {
		t.Fatal("ID token accepted as API credential")
	}
}

func TestTamperedRejected(t *testing.T) {
	f := fixture()
	tok := f.Mint(struct {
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
	}{Sub: "u1", Exp: time.Now().Add(time.Hour).Unix(), Kind: "access"})
	tampered := tok[:len(tok)-2] + "xx"
	if _, err := f.Validate(context.Background(), tampered); err == nil {
		t.Fatal("tampered token accepted")
	}
}
