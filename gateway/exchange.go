package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/highflame-ai/zeroid/pkg/authjwt"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

func boundedClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func readToken(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("invalid token file")
	}
	return token, nil
}

func (g *gateway) assertion() (string, error) {
	if g.key == nil {
		return readToken(g.cfg.WorkloadToken)
	}
	now := time.Now()
	token, err := jwt.NewBuilder().Issuer(g.cfg.ClientID).Subject(g.cfg.ClientID).Audience([]string{g.cfg.Issuer}).
		IssuedAt(now).Expiration(now.Add(time.Minute)).JwtID(rand.Text()).Build()
	if err != nil {
		return "", err
	}
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), g.key))
	return string(signed), err
}

var denied = errors.New("subject rejected")

func (g *gateway) exchange(ctx context.Context, subject, resource string, parent *authjwt.Claims) (string, *authjwt.Claims, error) {
	assertion, err := g.assertion()
	if err != nil {
		return "", nil, err
	}
	form := url.Values{
		"grant_type":            {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token_type":    {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token":         {subject},
		"resource":              {resource},
		"client_id":             {g.cfg.ClientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(g.cfg.Issuer, "/")+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	var result struct {
		Token string `json:"access_token"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return "", nil, err
	}
	if resp.StatusCode == 400 && result.Error == "invalid_grant" {
		return "", nil, denied
	}
	if resp.StatusCode != 200 || result.Token == "" {
		return "", nil, errors.New("exchange failed")
	}
	child, err := g.verifier.Verify(ctx, result.Token)
	if err != nil {
		return "", nil, err
	}
	if child.TokenExchange() != authjwt.TokenExchangeOnBehalf || child.ClientID() != g.cfg.ClientID || child.ActorClientID() != g.cfg.ClientID ||
		child.Subject != parent.Subject || child.AccountID != parent.AccountID || child.ProjectID != parent.ProjectID ||
		len(child.Resource) != 1 || child.RequireResource(resource) != nil || child.ExpiresAt.After(parent.ExpiresAt) {
		return "", nil, errors.New("unexpected exchange claims")
	}
	return result.Token, child, nil
}
