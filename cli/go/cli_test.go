package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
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
	t.Run("token", func(t *testing.T) {
		testTokenForms(t, run)
		testLoopback(t, binary)
	})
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

func testTokenForms(t *testing.T, run func(*testing.T, bool, ...string) string) {
	type request struct {
		path  string
		form  url.Values
		proof string
	}
	requests := make(chan request, 10)
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		for _, name := range []string{"X-Account-ID", "X-Project-ID", "X-User-ID", "Authorization"} {
			if r.Header.Get(name) != "" {
				t.Errorf("unexpected %s", name)
			}
		}
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		requests <- request{r.URL.Path, r.PostForm, r.Header.Get("DPoP")}
		switch r.URL.Path {
		case "/oauth2/bc-authorize":
			if r.PostForm.Has("client_secret") {
				fmt.Fprint(w, `{"auth_req_id":"handle","expires_in":60,"interval":1}`)
			} else {
				fmt.Fprint(w, `{"auth_req_id":"handle","expires_in":60}`)
			}
		case "/oauth2/token/revoke":
			if r.PostForm.Has("token_type_hint") {
				w.WriteHeader(204)
			} else {
				fmt.Fprint(w, "OK")
			}
		case "/oauth2/token/introspect":
			fmt.Fprint(w, `{"active":false}`)
		default:
			if r.PostForm.Get("auth_req_id") != "" && polls.Add(1) == 1 {
				w.WriteHeader(400)
				fmt.Fprint(w, `{"error":"authorization_pending"}`)
				return
			}
			fmt.Fprint(w, `{"access_token":"issued","extra":9007199254740993}`)
		}
	}))
	defer srv.Close()
	invoke := func(ok bool, args ...string) string {
		return run(t, ok, append([]string{"--server", srv.URL, "--user", "u", "--header", "Authorization: admin", "token"}, args...)...)
	}
	expect := func(path string, form url.Values) string {
		t.Helper()
		select {
		case got := <-requests:
			if got.path != path || got.form.Encode() != form.Encode() {
				t.Fatalf("got %s %v, want %s %v", got.path, got.form, path, form)
			}
			return got.proof
		default:
			t.Fatal("missing POST to " + path)
		}
		return ""
	}
	for _, tc := range []struct {
		args []string
		form url.Values
	}{
		{
			args: []string{
				"client-credentials",
				"--client-id", "c",
				"--client-secret", "a+b&=",
				"--scope", "read write",
				"--resource", "https://a/x,y",
				"--resource", "https://b",
				"--access-token-alg", "ML-DSA-65",
				"--audience", "aud",
			},
			form: url.Values{
				"grant_type":                       {"client_credentials"},
				"client_id":                        {"c"},
				"client_secret":                    {"a+b&="},
				"scope":                            {"read write"},
				"resource":                         {"https://a/x,y", "https://b"},
				"access_token_signed_response_alg": {"ML-DSA-65"},
				"audience":                         {"aud"},
			},
		},
		{
			args: []string{"client-credentials", "--client-assertion", "jwt"},
			form: url.Values{
				"grant_type":            {"client_credentials"},
				"client_assertion":      {"jwt"},
				"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			},
		},
		{
			args: []string{
				"jwt-bearer",
				"--assertion", "a.b.c",
				"--scope", "read",
			},
			form: url.Values{
				"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
				"assertion":  {"a.b.c"},
				"scope":      {"read"},
			},
		},
		{
			args: []string{
				"api-key",
				"--api-key", "zid_sk_test",
				"--scope", "read",
			},
			form: url.Values{
				"grant_type": {"api_key"},
				"api_key":    {"zid_sk_test"},
				"scope":      {"read"},
			},
		},
		{
			args: []string{
				"exchange",
				"--subject-token", "s",
				"--subject-token-type", "st",
				"--actor-token", "a",
				"--actor-token-type", "at",
				"--scope", "read",
				"--resource", "https://a",
				"--audience", "aud",
			},
			form: url.Values{
				"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
				"subject_token":      {"s"},
				"subject_token_type": {"st"},
				"actor_token":        {"a"},
				"actor_token_type":   {"at"},
				"scope":              {"read"},
				"resource":           {"https://a"},
				"audience":           {"aud"},
			},
		},
		{
			args: []string{"refresh", "--refresh-token", "rt", "--client-id", "c", "--client-secret", "s"},
			form: url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"rt"}, "client_id": {"c"}, "client_secret": {"s"}},
		},
		{
			args: []string{
				"refresh",
				"--refresh-token", "rt",
				"--client-id", "c",
				"--scope", "read",
			},
			form: url.Values{
				"grant_type":    {"refresh_token"},
				"refresh_token": {"rt"},
				"client_id":     {"c"},
				"scope":         {"read"},
			},
		},
		{
			args: []string{
				"auth-code",
				"--code", "x", "--client-secret", "s",
				"--code-verifier", "v",
				"--client-id", "c",
				"--redirect-uri", "https://app/cb",
			},
			form: url.Values{
				"grant_type": {"authorization_code"}, "client_secret": {"s"},
				"code":          {"x"},
				"code_verifier": {"v"},
				"client_id":     {"c"},
				"redirect_uri":  {"https://app/cb"},
			},
		},
	} {
		out := invoke(true, append([]string{"issue", "--json"}, tc.args...)...)
		if !json.Valid([]byte(out)) || !strings.Contains(out, "9007199254740993") {
			t.Fatal(out)
		}
		expect("/oauth2/token", tc.form)
	}
	if out := invoke(true, "introspect", "a+b"); !strings.Contains(out, "false") {
		t.Fatal(out)
	}
	expect("/oauth2/token/introspect", url.Values{"token": {"a+b"}})
	if out := invoke(true, "revoke", "at"); !strings.Contains(out, "true") {
		t.Fatal(out)
	}
	expect("/oauth2/token/revoke", url.Values{"token": {"at"}})
	invoke(true, "revoke", "rt", "--token-type-hint", "refresh_token")
	expect("/oauth2/token/revoke", url.Values{"token": {"rt"}, "token_type_hint": {"refresh_token"}})
	if out := invoke(true, "issue", "ciba", "--client-id", "c", "--group-hint", "ops", "--no-wait"); out != "handle\n" {
		t.Fatal(out)
	}
	expect("/oauth2/bc-authorize", url.Values{"client_id": {"c"}, "group_hint": {"ops"}})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	details := `[{"type":"read"}]`
	out := invoke(true, "issue", "ciba", "--client-id", "c", "--client-secret", "secret", "--login-hint", "me", "--binding-message", "ok", "--scope", "read", "--authorization-details", details, "--interval", "1ms", "--timeout", "5s", "--dpop-key", path, "--resource", "https://a")
	if !strings.Contains(out, "issued") || strings.Contains(out, "extra") {
		t.Fatal(out)
	}
	expect("/oauth2/bc-authorize", url.Values{"client_id": {"c"}, "client_secret": {"secret"}, "login_hint": {"me"}, "binding_message": {"ok"}, "scope": {"read"}, "authorization_details": {details}})
	previous := ""
	for range 2 {
		raw := expect("/oauth2/token", url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "client_id": {"c"}, "client_secret": {"secret"}, "auth_req_id": {"handle"}, "resource": {"https://a"}})
		proof, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		payload, err := proof.Verify(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]any
		if json.Unmarshal(payload, &claims) != nil || claims["htu"] != srv.URL+"/oauth2/token" || claims["htm"] != "POST" || claims["iat"] == nil || str(claims, "jti") == previous {
			t.Fatal("invalid DPoP claims")
		}
		previous = str(claims, "jti")
	}
	out = invoke(false, "issue", "ciba", "--client-id", "c", "--login-hint", "me", "--interval", "1ms", "--timeout", "100ms")
	if !strings.Contains(out, "deadline exceeded") {
		t.Fatal(out)
	}
	expect("/oauth2/bc-authorize", url.Values{"client_id": {"c"}, "login_hint": {"me"}})

	invoke(false, "issue", "jwt-bearer")
	invoke(false, "issue", "exchange")
	invoke(false, "issue", "auth-code", "--client-id", "c", "--code", "x")
	invoke(false, "issue", "auth-code", "--client-id", "c", "--listen", "0.0.0.0:0")
	invoke(false, "issue", "ciba", "--client-id", "c", "--login-hint", "me", "--group-hint", "g")
	invoke(false, "issue", "ciba", "--client-id", "c", "--login-hint", "me", "--authorization-details", "[")
	if len(requests) != 0 {
		t.Fatal("unexpected OAuth request")
	}
}

func testLoopback(t *testing.T, binary string) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	forms := make(chan url.Values, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		forms <- r.PostForm
		fmt.Fprint(w, `{"access_token":"ok"}`)
	}))
	defer srv.Close()
	cmd := exec.CommandContext(ctx, binary, "token", "issue", "auth-code", "--listen", "127.0.0.1:0", "--client-id", "c", "--scope", "openid", "--json")
	cmd.Env = []string{"ZEROID_SERVER=" + srv.URL, "ZEROIDCTL_CONFIG=" + filepath.Join(t.TempDir(), "config")}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	cmd.Stdout = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stderr)
	if !lines.Scan() {
		t.Fatal("missing verifier")
	}
	verifier := strings.TrimPrefix(lines.Text(), "PKCE verifier: ")
	if !lines.Scan() {
		t.Fatal("missing authorization URL")
	}
	auth, err := url.Parse(strings.TrimPrefix(lines.Text(), "Open: "))
	if err != nil {
		t.Fatal(err)
	}
	q := auth.Query()
	sum := sha256.Sum256([]byte(verifier))
	if auth.Path != "/oauth2/authorize" || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("scope") != "openid" {
		t.Fatal("invalid authorization URL")
	}
	callback := func(state string, want int) {
		req, err := http.NewRequestWithContext(ctx, "GET", q.Get("redirect_uri")+"?code=test&state="+state, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("callback returned %d", resp.StatusCode)
		}
	}
	callback("wrong", 400)
	callback(q.Get("state"), 200)
	if err := cmd.Wait(); err != nil || !json.Valid(output.Bytes()) {
		t.Fatalf("exchange: %v", err)
	}
	select {
	case form := <-forms:
		if form.Get("code") != "test" || form.Get("code_verifier") != verifier || form.Get("redirect_uri") != q.Get("redirect_uri") {
			t.Fatal("incorrect PKCE exchange")
		}
	default:
		t.Fatal("missing exchange")
	}
}
