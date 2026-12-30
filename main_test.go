package main

import (
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"
)

func TestRejectMismatchedDelegation(t *testing.T) {
	expiry := time.Now().Add(5 * time.Minute)
	root, err := jwt.NewBuilder().Subject("team-a").Expiration(expiry).Claim("mission_id", "request-1").Build()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]struct {
		claim string
		value any
	}{
		"other requester":  {"sub", "team-b"},
		"other delegation": {"mission_id", "request-2"},
		"other actor":      {"act", map[string]any{"sub": "other"}},
		"other MCP":        {"aud", []string{"grafana"}},
		"multiple MCPs":    {"aud", []string{"kubernetes", "grafana"}},
		"extra scope":      {"scope", "kubernetes:read grafana:read"},
		"outlives parent":  {"exp", expiry.Add(time.Minute)},
	} {
		t.Run(name, func(t *testing.T) {
			child, err := jwt.NewBuilder().Subject("team-a").Expiration(expiry).Claim("mission_id", "request-1").
				Audience([]string{"kubernetes"}).Claim("scope", "kubernetes:read").Claim("act", map[string]any{"sub": "rca"}).Build()
			if err != nil {
				t.Fatal(err)
			}
			if err := child.Set(change.claim, change.value); err != nil {
				t.Fatal(err)
			}
			if _, err := checkChild(root, child, "rca", "kubernetes", "kubernetes:read"); err == nil {
				t.Fatal("accepted mismatched token")
			}
		})
	}
}
