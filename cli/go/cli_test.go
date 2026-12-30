package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Use a fresh process for each invocation so Cobra flags and cached settings
// have the same lifetime as in the installed CLI.
func TestCLI(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "zeroidctl")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	config := filepath.Join(dir, "config.json")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ready":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/health", "/.well-known/jwks.json":
			fmt.Fprint(w, "{}")
		case "/agents/register":
			fmt.Fprint(w, `{"identity":{"id":"agent"}}`)
		case "/oauth/clients/c":
			fmt.Fprint(w, `{"client":{"id":"client"}}`)
		default:
			if r.Method == http.MethodGet {
				json.NewEncoder(w).Encode(r.Header.Get("Authorization"))
				return
			}
			io.Copy(w, r.Body)
		}
	}))
	defer srv.Close()
	run := func(t *testing.T, success bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(binary, args...)
		cmd.Env = []string{"ZEROIDCTL_CONFIG=" + config, "ZEROID_SERVER=" + srv.URL, "ZEROID_ACCOUNT_ID=a", "ZEROID_PROJECT_ID=p"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != success || strings.Contains(string(out), "panic:") {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return string(out)
	}
	checkJSON := func(t *testing.T, want string, args ...string) {
		t.Helper()
		out := run(t, true, append(args, "-o", "json")...)
		var compact bytes.Buffer
		if err := json.Compact(&compact, []byte(out)); err != nil || compact.String() != want {
			t.Errorf("%v: got %s, want %s", args, out, want)
		}
	}
	t.Run("request and response", func(t *testing.T) {
		checkJSON(t, `{"name":"ops"}`, "policy", "create", "-d", `{"name":"ops"}`)
		checkJSON(t, `{"name":"ops"}`, "policy", "create", "--name", "ops")
		checkJSON(t, `{"name":"ops"}`, "policy", "create", "-d", `{"name":"original"}`, "--name", "ops")
		checkJSON(t, `{"issuer":"url","kind":"person"}`, "issuer", "create", "-d", `{"issuer":"url","kind":"person"}`)
		checkJSON(t, `{"external_id":"id","metadata":{"id":9007199254740993},"owner_user_id":"u","values":[9007199254740993]}`, "identity", "create", "-d", `{"external_id":"id","owner_user_id":"u","values":[9007199254740993]}`, "--metadata", `{"id":9007199254740993}`)
		checkJSON(t, `{"identity":{"id":"agent"}}`, "agent", "register", "-d", `{"name":"ops","external_id":"id","created_by":"u"}`)
		checkJSON(t, `{"client":{"id":"client"}}`, "client", "get", "c")
		run(t, false, "policy", "create", "-d", "null", "--name", "ops")
		run(t, false, "policy", "create", "-d", "{} {}", "--name", "ops")
		run(t, false, "identity", "create", "--external-id", "id")
		run(t, false, "identity", "update", "id", "--metadata", "{} {}")
	})
	t.Run("optional client", func(t *testing.T) {
		args := []string{"binding", "create", "--issuer-id", "i", "--subject-key", "s", "--identity-id", "id"}
		checkJSON(t, `{"identity_id":"id","subject_key":"s"}`, append(args, "--with-client=false", "--client-id", "other")...)
		checkJSON(t, `{"identity_id":"id","oauth_client":{"client_id":"s"},"subject_key":"s"}`, append(args, "--with-client")...)
	})
	t.Run("status", func(t *testing.T) {
		for _, format := range []string{"json", "table"} {
			out := run(t, false, "status", "-o", format)
			for _, part := range []string{"/health", "/ready", "503", "/.well-known/jwks.json"} {
				if !strings.Contains(out, part) {
					t.Errorf("missing %s in %s", part, out)
				}
			}
		}
	})
	t.Run("profile headers", func(t *testing.T) {
		if err := os.WriteFile(config, []byte(`{"active_profile":"p","profiles":{"p":{"server":"`+srv.URL+`","headers":{"authorization":"old","Authorization":"older"}}}}`), 0644); err != nil {
			t.Fatal(err)
		}
		original, err := os.Stat(config)
		if err != nil {
			t.Fatal(err)
		}
		run(t, false, "api", "GET", "/echo")
		run(t, true, "config", "set", "p", "--header", "AUTHORIZATION: new")
		info, err := os.Stat(config)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("config permissions: %v %v", info, err)
		}
		if os.SameFile(original, info) {
			t.Error("config overwritten in place")
		}
		run(t, false, "config", "set", "p", "--server", "invalid")
		checkJSON(t, `"new"`, "api", "GET", "/echo")
		checkJSON(t, `""`, "api", "GET", "/echo", "--server", srv.URL+"/other")
		run(t, true, "config", "set", "p", "--server", srv.URL+"/other")
		checkJSON(t, `""`, "api", "GET", "/echo", "--server", srv.URL+"/other")
		run(t, true, "config", "set", "p", "--header", "Authorization: other")
		checkJSON(t, `""`, "api", "GET", "/echo")
		run(t, true, "config", "set", "p", "--account", "retained", "--server=")
		checkJSON(t, `{"name":"p","profile":{"account_id":"retained"}}`, "config", "show", "p")
	})
}
