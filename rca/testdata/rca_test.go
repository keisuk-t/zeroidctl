// Run through Go's overlay in the ZeroID integration package.
package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/highflame-ai/zeroid/internal/mockidp"
	"github.com/stretchr/testify/require"
)

func TestZeroidctlRCA(t *testing.T) {
	f := newDBFederation(t)
	tenant := newTITenant(t)
	status, row := f.call(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind":         "workload",
		"display_name": "RCA cluster",
		"issuer":       f.idp.K8sIssuer(),
		"audiences":    []string{federationIssuer},
	}, tenant.headers)
	require.Equal(t, 201, status)
	resources := []string{"https://k8s.example/mcp", "https://grafana.example/mcp"}
	probeDir := os.Getenv("ZEROIDCTL_PROBE_DIR")
	if probeDir != "" {
		resources = []string{"http://127.0.0.1:18081/mcp", "http://127.0.0.1:18082/mcp"}
	}
	scopes := []string{"kubernetes:read", "grafana:read"}
	register := func(name, grant, publicKey string) (string, string) {
		policy := createRichCredentialPolicy(t, map[string]any{
			"name":                 uid(name),
			"allowed_grant_types":  []string{grant},
			"allowed_scopes":       scopes,
			"allowed_resources":    resources,
			"max_ttl_seconds":      600,
			"max_delegation_depth": 1,
		}, tenant.headers)
		resp := post(t, adminPath("/identities"), map[string]any{
			"external_id":          name,
			"identity_type":        "agent",
			"trust_level":          "unverified",
			"owner_user_id":        "user-test-owner",
			"credential_policy_id": policy,
			"public_key_pem":       publicKey,
		}, tenant.headers)
		defer resp.Body.Close()
		require.Equal(t, 201, resp.StatusCode)
		identity := decode(t, resp)
		return identity["id"].(string), identity["wimse_uri"].(string)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, actor := register("rca-agent", "token_exchange", ecPublicKeyPEM(t, key))
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	var bindings []map[string]any
	probePath := filepath.Join(t.TempDir(), "routes.json")
	for index, ns := range []string{"team-a", "team-b"} {
		id, requester := register(ns, "client_credentials", "")
		subject := "system:serviceaccount:" + ns + ":requester"
		code, _ := f.bind(t, tenant, row["id"].(string), subject, id, false)
		require.Equal(t, 201, code)
		orgID := index + 2
		bindings = append(bindings, map[string]any{
			"requester":           requester,
			"clientId":            f.idp.K8sIssuer() + "#" + subject,
			"namespace":           ns,
			"orgId":               orgID,
			"kubernetesTokenFile": filepath.Join(probeDir, ns+".k8s"),
			"grafanaTokenFile":    filepath.Join(probeDir, ns+".grafana"),
		})
		t.Run(ns, func(t *testing.T) {
			t.Parallel()
			assertion := f.mint(t, mockidp.ProfileK8sServiceAccount, map[string]any{"sub": subject, "aud": federationIssuer, "jti": uid("jti")})
			run := func() ([]byte, error) {
				reader, writer, err := os.Pipe()
				require.NoError(t, err)
				defer reader.Close()
				require.NoError(t, pem.Encode(writer, &pem.Block{Type: "PRIVATE KEY", Bytes: der}))
				require.NoError(t, writer.Close())
				cmd := exec.Command(os.Getenv("ZEROIDCTL"), "-server", f.http.URL, "-issuer", federationIssuer,
					"-actor", actor, "-actor-key", "/dev/fd/3", "-kubernetes", resources[0], "-grafana", resources[1])
				if probeDir != "" {
					cmd.Args = append(cmd.Args, "-probe", probePath)
				}
				cmd.ExtraFiles = []*os.File{reader}
				cmd.Stdin = strings.NewReader(assertion)
				output, err := cmd.CombinedOutput()
				require.False(t, strings.Contains(string(output), assertion))
				return output, err
			}
			output, err := run()
			require.NoError(t, err, string(output))
			var tokens []struct {
				Requester, Actor, Audience, Scope, ExpiresAt string
				Probe                                        struct {
					RequestID, Namespace, Tool string
					OrgID                      int
				}
			}
			require.NoError(t, json.Unmarshal(output, &tokens))
			require.Len(t, tokens, 2)
			for i, token := range tokens {
				require.Equal(t, requester, token.Requester)
				require.Equal(t, actor, token.Actor)
				require.Equal(t, resources[i], token.Audience)
				require.Equal(t, scopes[i], token.Scope)
				require.NotEmpty(t, token.ExpiresAt)
			}
			if probeDir != "" {
				pods, folders := tokens[0].Probe, tokens[1].Probe
				require.NotEmpty(t, pods.RequestID)
				require.Equal(t, pods.RequestID, folders.RequestID)
				require.Equal(t, "pods_list_in_namespace", pods.Tool)
				require.Equal(t, ns, pods.Namespace)
				require.Equal(t, "search_folders", folders.Tool)
				require.Equal(t, orgID, folders.OrgID)
			}
			t.Logf("%s: %s", subject, output)
			replay, err := run()
			require.Error(t, err)
			require.Contains(t, string(replay), "401")
		})
	}
	if probeDir != "" {
		data, err := json.Marshal(map[string]any{
			"server": f.http.URL, "issuer": federationIssuer, "actor": actor,
			"kubernetes": resources[0], "grafana": resources[1], "bindings": bindings,
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(probePath, data, 0600))
	}
}
