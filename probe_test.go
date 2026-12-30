package main

import (
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"
)

func TestAdmission(t *testing.T) {
	binding := route{
		Requester: "team-a", ClientID: "https://cluster#system:serviceaccount:team-a:requester",
		Namespace: "team-a", OrgID: 2, KubernetesTokenFile: "k8s", GrafanaTokenFile: "grafana",
	}
	root, err := jwt.NewBuilder().Subject(binding.Requester).Claim("client_id", binding.ClientID).
		Claim("mission_id", "mission-a").Expiration(time.Now().Add(5 * time.Minute)).Build()
	if err != nil {
		t.Fatal(err)
	}
	trusted := routes{Actor: "rca", Kubernetes: "kubernetes", Grafana: "grafana", Bindings: []route{binding}}
	admissionA, err := trusted.admit(root)
	if err != nil {
		t.Fatal(err)
	}
	if admissionA.id == "" || admissionA.binding != binding {
		t.Fatal("wrong admission")
	}

	for name, change := range map[string]func(*route){
		"different caller":     func(b *route) { b.Requester = "team-b" },
		"different issuer":     func(b *route) { b.ClientID = "https://other#system:serviceaccount:team-a:requester" },
		"different namespace":  func(b *route) { b.Namespace = "team-b" },
		"missing organization": func(b *route) { b.OrgID = 0 },
		"missing credential":   func(b *route) { b.GrafanaTokenFile = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := binding
			change(&bad)
			if _, err := (routes{Bindings: []route{bad}}).admit(root); err == nil {
				t.Fatal("accepted invalid binding")
			}
		})
	}
	trusted.Bindings = append(trusted.Bindings, binding)
	if _, err := trusted.admit(root); err == nil {
		t.Fatal("accepted ambiguous binding")
	}

	for name, tc := range map[string]struct{ id, mission, target, want string }{
		"wrong request":             {"other", "mission-a", "kubernetes", "invalid RCA request or expired token"},
		"same caller other mission": {admissionA.id, "mission-b", "kubernetes", "delegation tree mismatch for kubernetes:read"},
		"wrong MCP":                 {admissionA.id, "mission-a", "grafana", "unexpected delegated claims for grafana:read"},
		"unregistered MCP":          {admissionA.id, "mission-a", "other", "unknown MCP target"},
	} {
		t.Run(name, func(t *testing.T) {
			child, err := jwt.NewBuilder().Subject(binding.Requester).Claim("mission_id", tc.mission).
				Audience([]string{"kubernetes"}).Claim("act", map[string]any{"sub": "rca"}).
				Claim("scope", "kubernetes:read").Expiration(time.Now().Add(time.Minute)).Build()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := admissionA.call(tc.id, child, tc.target); err == nil || err.Error() != tc.want {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}
