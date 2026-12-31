package main

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExample(t *testing.T) {
	c, err := loadConfig("gateway.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Bindings) != 3 || c.Bindings[1].Requester != c.Bindings[0].Requester {
		t.Fatal("invalid bindings")
	}
	for _, name := range []string{"", "..", "a/b", "a?b", "a.%2e"} {
		cred := c.Bindings[1].Credential
		cred.ServiceAccount = name
		if cred.valid() {
			t.Errorf("accepted service account %q", name)
		}
	}
	for _, raw := range []string{"http://example.com", "https://user@host", "https://host/#fragment", "https://host?query"} {
		if validEndpoint(raw) {
			t.Errorf("accepted %s", raw)
		}
	}
}

func TestKubernetes(t *testing.T) {
	c, err := loadConfig("gateway.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	caFile := filepath.Join(dir, "ca.crt")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/namespaces/team-a/serviceaccounts/reader/token" {
			t.Error("wrong TokenRequest target")
		}
		var request struct {
			APIVersion, Kind string
			Spec             struct {
				Audiences         []string
				ExpirationSeconds int
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		if request.APIVersion != "authentication.k8s.io/v1" || request.Kind != "TokenRequest" || len(request.Spec.Audiences) != 1 || request.Spec.Audiences[0] != c.Bindings[1].Credential.Audience || request.Spec.ExpirationSeconds != 600 {
			t.Error("wrong TokenRequest spec")
		}
		if r.Header.Get("Authorization") != "Bearer gateway" {
			w.WriteHeader(403)
			return
		}
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"status":{"token":"reader","expirationTimestamp":%q}}`, time.Now().Add(10*time.Minute).Format(time.RFC3339))
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caFile, ca, 0600); err != nil {
		t.Fatal(err)
	}
	c.Kubernetes = kubeConfig{Server: server.URL, CAFile: caFile, TokenFile: tokenFile}
	client, err := c.Kubernetes.client()
	if err != nil {
		t.Fatal(err)
	}
	g := gateway{cfg: c, kube: client}
	for _, value := range []string{"gateway", "rotated"} {
		if err := os.WriteFile(tokenFile, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := g.serviceAccountToken(t.Context(), c.Bindings[1].Credential)
		if value == "gateway" && (err != nil || got != "reader") {
			t.Fatalf("TokenRequest failed: %v", err)
		}
		if value == "rotated" && (err == nil || got != "") {
			t.Fatal("accepted denied TokenRequest")
		}
	}
}

func TestStreamableHTTP(t *testing.T) {
	for _, method := range []string{"GET", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.RequestURI() != "/fixed" || r.Method != method || r.Header.Get("Last-Event-Id") != "cursor" || r.Header.Get("Mcp-Protocol-Version") != "2025-06-18" || r.Header.Get("Authorization") != "Bearer child" || r.Header.Get("X-Forwarded-User") != "" || r.Header.Get("Origin") != "" {
					t.Error("unexpected request")
				}
				w.WriteHeader(202)
			}))
			defer downstream.Close()
			req := httptest.NewRequest(method, "/mcp/test?resource=other", nil)
			req.Header.Set("Authorization", "Bearer parent")
			req.Header.Set("X-Forwarded-User", "other")
			req.Header.Set("Origin", "https://gateway.example")
			req.Header.Set("Last-Event-Id", "cursor")
			req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
			recorder := httptest.NewRecorder()
			proxyMCP(recorder, req, downstream.URL+"/fixed", "child", func(int) {}, func(status int) { t.Errorf("proxy rejected: %d", status) })
			if recorder.Code != 202 {
				t.Fatal(recorder.Code)
			}
		})
	}
}

func TestSelectCredential(t *testing.T) {
	scoped := binding{User: "alice", Credential: credential{Type: "zeroid"}}
	fallback := binding{Credential: credential{Type: "file", File: "token"}}
	for _, bindings := range [][]binding{{scoped, scoped}, {scoped, fallback}, {fallback, scoped}} {
		if selectCredential(bindings, "alice") != nil {
			t.Fatal("accepted ambiguous binding")
		}
	}
	if selectCredential([]binding{scoped}, "") != nil {
		t.Fatal("missing user matched a restricted binding")
	}
	if selected := selectCredential([]binding{scoped, fallback}, "bob"); selected == nil || selected.Type != "file" {
		t.Fatal("wrong credential")
	}
}

func TestOrigin(t *testing.T) {
	if !sameOrigin("https://Example.com:443/mcp", "https://example.com") || !sameOrigin("http://127.0.0.1/mcp", "http://127.0.0.1:80") {
		t.Fatal("default port mismatch")
	}
	for _, origin := range []string{"null", "https://other.example", "https://example.com:444", "http://example.com", "https://example.com/path", "https://user@example.com"} {
		if sameOrigin("https://example.com/mcp", origin) {
			t.Errorf("accepted %s", origin)
		}
	}
}
