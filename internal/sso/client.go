// Package sso integrates with the sibling SSO platform (read-only).
// Verified contracts (see docs/integration/SSO_CONTRACT.md):
//   - Supabase Auth JWT validated via JWKS (see internal/auth).
//   - Authorization decision: POST /api/v1/authorize
//     {tenant_id, subject_id, action, resource, ...} -> {effect: allow|deny}
package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type DecisionRequest struct {
	TenantID      string         `json:"tenant_id"`
	Application   string         `json:"application,omitempty"`
	SubjectID     string         `json:"subject_id"`
	Action        string         `json:"action"`
	Resource      string         `json:"resource"`
	ResourceID    string         `json:"resource_id,omitempty"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	Relationships map[string]any `json:"relationships,omitempty"`
}

type DecisionResponse struct {
	DecisionID    string   `json:"decision_id"`
	Effect        string   `json:"effect"`
	ReasonCodes   []string `json:"reason_codes"`
	PolicyVersion string   `json:"policy_version"`
}

func (d DecisionResponse) Allowed() bool { return d.Effect == "allow" }

type Client struct {
	AuthorizeURL string
	HTTP         *http.Client
}

func NewClient(authorizeURL string) *Client {
	return &Client{AuthorizeURL: authorizeURL, HTTP: &http.Client{Timeout: 5 * time.Second}}
}

// Authorize asks SSO for a default-deny decision. Any error/ambiguity → deny.
func (c *Client) Authorize(ctx context.Context, bearer string, req DecisionRequest) (DecisionResponse, error) {
	if c.AuthorizeURL == "" {
		return DecisionResponse{Effect: "deny", ReasonCodes: []string{"sso-unconfigured"}}, nil
	}
	body, _ := json.Marshal(req)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.AuthorizeURL, bytes.NewReader(body))
	if err != nil {
		return DecisionResponse{Effect: "deny"}, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		hreq.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.HTTP.Do(hreq)
	if err != nil {
		return DecisionResponse{Effect: "deny", ReasonCodes: []string{"sso-unavailable"}}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return DecisionResponse{Effect: "deny", ReasonCodes: []string{fmt.Sprintf("sso-http-%d", resp.StatusCode)}}, nil
	}
	var dec DecisionResponse
	if err := json.NewDecoder(resp.Body).Decode(&dec); err != nil {
		return DecisionResponse{Effect: "deny"}, err
	}
	if dec.Effect != "allow" && dec.Effect != "deny" {
		dec.Effect = "deny"
	}
	return dec, nil
}
