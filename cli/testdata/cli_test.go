// Run through Go's overlay in the ZeroID integration package.
package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestZeroidctlAdmin drives the cli/go binary against a real ZeroID with
// DB-backed federation: policy -> identity -> issuer -> binding setup, then
// the read commands.
func TestZeroidctlAdmin(t *testing.T) {
	f := newDBFederation(t)
	tenant := newTITenant(t)
	bin := os.Getenv("ZEROIDCTL")
	require.NotEmpty(t, bin)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "agent.pub")
	require.NoError(t, os.WriteFile(keyFile, []byte(ecPublicKeyPEM(t, key)), 0o600))

	env := append(os.Environ(),
		"ZEROID_SERVER="+f.http.URL,
		"ZEROID_ACCOUNT_ID="+tenant.account,
		"ZEROID_PROJECT_ID="+tenant.project,
		"ZEROID_USER_ID=admin@"+tenant.account,
		"ZEROIDCTL_CONFIG="+filepath.Join(t.TempDir(), "config.json"),
	)
	run := func(args ...string) map[string]any {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s: %s", args, out)
		var body map[string]any
		require.NoError(t, json.Unmarshal(out, &body), "%s: %s", args, out)
		return body
	}

	policy := run("policy", "create", "-o", "json",
		"--name", uid("cli-policy"),
		"--allowed-grant-types", "client_credentials,urn:ietf:params:oauth:grant-type:token-exchange",
		"--allowed-scopes", "kubernetes:read,grafana:read",
		"--allowed-resources", "https://k8s.example/mcp,https://grafana.example/mcp",
		"--max-ttl", "600", "--max-delegation-depth", "1")
	policyID, _ := policy["id"].(string)
	require.NotEmpty(t, policyID)

	identity := run("identity", "create", "-o", "json",
		"--external-id", uid("cli-agent"), "--owner-user-id", "user-admin",
		"--type", "agent", "--trust-level", "unverified",
		"--policy", policyID, "--public-key-file", keyFile)
	identityID, _ := identity["id"].(string)
	wimse, _ := identity["wimse_uri"].(string)
	require.NotEmpty(t, identityID)
	require.Contains(t, wimse, "spiffe://")

	issuer := run("issuer", "create", "-o", "json",
		"--issuer", f.idp.K8sIssuer(), "--kind", "workload",
		"--display-name", "cli test cluster",
		"--audiences", federationIssuer)
	issuerID, _ := issuer["id"].(string)
	require.NotEmpty(t, issuerID)
	require.NotEmpty(t, issuer["jwks_uri"])

	check := run("issuer", "check", "-o", "json",
		"--issuer", f.idp.K8sIssuer(), "--kind", "workload")
	require.Equal(t, true, check["reachable"])
	require.Greater(t, check["key_count"], float64(0))

	subject := "system:serviceaccount:team-a:requester"
	binding := run("binding", "create", "-o", "json",
		"--issuer-id", issuerID, "--subject-key", subject,
		"--identity-id", identityID, "--with-client")
	bindingID, _ := binding["id"].(string)
	require.NotEmpty(t, bindingID)
	require.Equal(t, true, binding["enabled"])

	agent := run("agent", "register", "-o", "json",
		"--name", uid("cli-reg"), "--external-id", uid("cli-reg"), "--created-by", "user-admin")
	apiKey, _ := agent["api_key"].(string)
	require.True(t, strings.HasPrefix(apiKey, "zid_sk_"), "agent register: %v", agent)

	list := run("issuer", "list", "-o", "json")
	require.Len(t, list["items"], 1)

	bindings := run("binding", "list", "-o", "json", "--issuer-id", issuerID)
	require.Len(t, bindings["items"], 1)

	got := run("identity", "get", "-o", "json", identityID)
	require.Equal(t, wimse, got["wimse_uri"])

	keys := run("apikey", "list", "-o", "json")
	require.NotEmpty(t, keys["keys"])

	chains := run("delegation", "chains", "-o", "json")
	require.Contains(t, chains, "chains")

	viaAPI := run("api", "GET", "/identities/"+identityID)
	require.Equal(t, identityID, viaAPI["id"])

	// Table mode: the default output has a header and one row per policy,
	// including the tenant default.
	cmd := exec.Command(bin, "policy", "list")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	require.GreaterOrEqual(t, len(lines), 2)
	require.Contains(t, lines[0], "ID")
	require.Contains(t, string(out), policyID)

	// Missing tenant context explains itself.
	cmd = exec.Command(bin, "identity", "list")
	cmd.Env = []string{"ZEROIDCTL_CONFIG=" + filepath.Join(t.TempDir(), "none.json"), "ZEROID_SERVER=" + f.http.URL}
	out, err = cmd.CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(out), "--account")

	// Status needs only a server.
	cmd = exec.Command(bin, "status")
	cmd.Env = []string{"ZEROIDCTL_CONFIG=" + filepath.Join(t.TempDir(), "none.json"), "ZEROID_SERVER=" + f.http.URL}
	out, err = cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), "health")
}
