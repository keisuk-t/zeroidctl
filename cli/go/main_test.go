package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidEndpoint(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"https://zeroid.example", true},
		{"https://zeroid.example:8443", true},
		{"http://127.0.0.1:8899", true},
		{"http://localhost:8899", true},
		{"http://zeroid.example", false},
		{"https://zeroid.example?x=1", false},
		{"https://user@zeroid.example", false},
		{"ftp://zeroid.example", false},
		{"", false},
	} {
		if got := validEndpoint(tc.address); got != tc.want {
			t.Errorf("validEndpoint(%q) = %v, want %v", tc.address, got, tc.want)
		}
	}
}

func TestAPIError(t *testing.T) {
	err := apiError(http.StatusUnprocessableEntity,
		[]byte(`{"status":422,"title":"Validation failed","detail":"claim_mapping_reserved: role is reserved","code":"claim_mapping_reserved"}`))
	got := err.Error()
	for _, want := range []string{"HTTP 422", "Validation failed", "claim_mapping_reserved"} {
		if !strings.Contains(got, want) {
			t.Errorf("apiError() = %q, want substring %q", got, want)
		}
	}
	// A non-JSON body must degrade to just the status.
	if err := apiError(http.StatusBadGateway, []byte("upstream down")); err.Error() != "HTTP 502" {
		t.Errorf("apiError(non-JSON) = %q, want %q", err.Error(), "HTTP 502")
	}
}

func TestItemsAndStr(t *testing.T) {
	body := map[string]any{
		"identities": []any{
			map[string]any{"id": "i-1", "status": "active", "allowed_scopes": []any{"a", "b"}},
		},
		"total": float64(1),
	}
	rows := items(body, "identities")
	if len(rows) != 1 || str(rows[0], "id") != "i-1" {
		t.Fatalf("items() = %v", rows)
	}
	if got := joinList(rows[0], "allowed_scopes"); got != "a,b" {
		t.Errorf("joinList() = %q", got)
	}
	if items(body, "missing") != nil {
		t.Error("items() on a missing key should be nil")
	}
}

func TestTenantHeadersAndQuery(t *testing.T) {
	var seen http.Header
	var seenQuery url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header
		seenQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items":[{"id":"x"}]}`)
	}))
	defer srv.Close()

	resolved = &settings{
		server:  srv.URL,
		account: "acct-1",
		project: "proj-1",
		user:    "admin@x",
		headers: []string{"Authorization: Bearer admin-token"},
	}
	defer func() { resolved = nil }()
	httpClient = srv.Client()
	defer func() { httpClient = nil }()

	c, err := api()
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := c.do(http.MethodGet, "/things", url.Values{"q": {"v"}}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if seen.Get("X-Account-ID") != "acct-1" || seen.Get("X-Project-ID") != "proj-1" || seen.Get("X-User-ID") != "admin@x" {
		t.Errorf("tenant headers = %v", seen)
	}
	if seen.Get("Authorization") != "Bearer admin-token" {
		t.Errorf("custom header missing: %v", seen)
	}
	if seenQuery.Get("q") != "v" {
		t.Errorf("query = %v", seenQuery)
	}
}

func TestProfilePrecedence(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "config.json")
	if err := os.WriteFile(config, []byte(`{
		"active_profile": "stored",
		"profiles": {"stored": {"server": "https://stored.example", "account_id": "acct-stored", "project_id": "proj-stored"}}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZEROIDCTL_CONFIG", config)
	t.Setenv("ZEROID_ACCOUNT_ID", "acct-env")
	flags.server, flags.account, flags.project, flags.user, flags.profile = "", "", "", "", ""
	resolved = nil
	defer func() { resolved = nil }()

	s, err := resolve()
	if err != nil {
		t.Fatal(err)
	}
	if s.server != "https://stored.example" {
		t.Errorf("server = %q, want profile value", s.server)
	}
	if s.account != "acct-env" {
		t.Errorf("account = %q, want env to beat profile", s.account)
	}
	if s.project != "proj-stored" {
		t.Errorf("project = %q, want profile value", s.project)
	}
}

func TestConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ZEROIDCTL_CONFIG", filepath.Join(dir, "sub", "config.json"))
	cfg := configFile{
		ActiveProfile: "prod",
		Profiles:      map[string]profile{"prod": {Server: "https://a.example", AccountID: "a", Headers: map[string]string{"X": "y"}}},
	}
	if err := writeConfig(cfg); err != nil {
		t.Fatal(err)
	}
	got, err := readConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got.ActiveProfile != "prod" || got.Profiles["prod"].Headers["X"] != "y" {
		t.Errorf("round trip = %+v", got)
	}
	info, err := os.Stat(filepath.Join(dir, "sub", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %o, want 600", info.Mode().Perm())
	}
}

func TestWriteConfigThroughSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shared.json")
	link := filepath.Join(dir, "config.json")
	if err := os.WriteFile(target, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZEROIDCTL_CONFIG", link)
	if err := writeConfig(configFile{ActiveProfile: "first"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	// The link remains in place while its destination is absent.
	if err := writeConfig(configFile{ActiveProfile: "prod"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Readlink(link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZEROIDCTL_CONFIG", target)
	cfg, err := readConfig()
	if err != nil || cfg.ActiveProfile != "prod" {
		t.Fatalf("target config = %+v, err = %v", cfg, err)
	}
}
