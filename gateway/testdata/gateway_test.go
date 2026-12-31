package integration_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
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

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestZeroidctlGateway(t *testing.T) {
	const resource = testServedResourcePrefix + "gateway"
	cfg := testServiceTokens
	cfg.ServedResources = map[string][]string{testOnBehalfClient: {resource}, testWorkloadClient: {resource}}
	testZeroIDServer.SetServiceTokens(cfg)
	defer testZeroIDServer.SetServiceTokens(testServiceTokens)
	svc := gateway(t)
	workloadService(t)
	der, err := x509.MarshalPKCS8PrivateKey(svc.key)
	require.NoError(t, err)
	for _, id := range []string{svc.id, testWorkloadClient} {
		t.Run(id, func(t *testing.T) {
			var calls atomic.Int32
			received := make(chan string, 1)
			downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.RequestURI() != "/mcp" || r.Header.Get("Mcp-Session-Id") != "session" || r.Header.Get("Cookie") != "" {
					w.WriteHeader(400)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Mcp-Session-Id", "session")
				if calls.Load() <= 2 {
					received <- strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				}
				io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}\n\n")
			}))
			defer downstream.Close()
			target := downstream.URL + "/mcp"
			agent, secret := registerLinkedCCClient(t, adminHeaders(), true)
			mint := func(clientID, secret, res string) string {
				status, body := ccToken(t, map[string]any{"grant_type": "client_credentials", "client_id": clientID, "client_secret": secret, "resource": res})
				require.Equal(t, 200, status)
				return body["access_token"].(string)
			}
			token := mint(agent, secret, resource)
			parent := decodeJWTPayload(t, token)
			user := parent["sub"].(string)
			dir := t.TempDir()
			file := filepath.Join(dir, "downstream")
			require.NoError(t, os.WriteFile(file, []byte("test-file-token\n"), 0600))
			binding := func(route, owner string, credential map[string]string) map[string]any {
				return map[string]any{
					"accountId": testAccountID, "projectId": testProjectID, "requester": user, "clientId": agent,
					"resolvedUserId": owner, "route": route, "resource": target, "credential": credential,
				}
			}
			direct := map[string]string{"type": "zeroid"}
			config := map[string]any{
				"issuer": testIssuer, "resource": resource, "clientId": id,
				"bindings": []map[string]any{
					binding("test", "user-test-owner", direct),
					binding("other", "another-owner", direct),
					binding("file", "user-test-owner", map[string]string{"type": "file", "file": file}),
				},
			}
			fd, err := unix.MemfdCreate("gateway-client", unix.MFD_CLOEXEC)
			require.NoError(t, err)
			credentialFile := os.NewFile(uintptr(fd), "gateway-client")
			defer credentialFile.Close()
			if id == svc.id {
				config["privateKey"] = "/dev/fd/3"
				require.NoError(t, pem.Encode(credentialFile, &pem.Block{Type: "PRIVATE KEY", Bytes: der}))
			} else {
				config["workloadToken"] = "/dev/fd/3"
				_, err = io.WriteString(credentialFile, saToken(t, testWorkloadSubject, nil, nil))
				require.NoError(t, err)
			}

			path := filepath.Join(dir, "config.json")
			data, err := json.Marshal(config)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(path, data, 0600))
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			addr := l.Addr().String()
			require.NoError(t, l.Close())
			issuer, err := url.Parse(testIssuer)
			require.NoError(t, err)
			cmd := exec.Command(os.Getenv("GATEWAY"), "-config", path, "-listen", addr)
			cmd.Env = append(os.Environ(), "TEST_SERVER="+testServer.URL, "TEST_ISSUER_HOST="+issuer.Host)
			cmd.ExtraFiles = []*os.File{credentialFile}
			var logs bytes.Buffer
			cmd.Stderr = &logs
			require.NoError(t, cmd.Start())
			defer func() {
				cmd.Process.Kill()
				cmd.Wait()
				require.False(t, strings.Contains(logs.String(), token))
				if t.Failed() {
					t.Log(logs.String())
					return
				}
				var audit map[string]any
				require.NoError(t, json.NewDecoder(&logs).Decode(&audit))
				require.Equal(t, parent["jti"], audit["parent_jti"])
				require.NotEmpty(t, audit["mission_id"])
				require.Equal(t, agent, audit["client_id"])
				require.Equal(t, user, audit["sub"])
				require.Equal(t, target, audit["resource"])
				require.Equal(t, id, audit["act"].(map[string]any)["client_id"])
			}()
			require.Eventually(t, func() bool {
				conn, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					return false
				}
				conn.Close()
				return true
			}, 5*time.Second, 20*time.Millisecond)
			call := func(route, subject string, want int) string {
				req, err := http.NewRequest("POST", "http://"+addr+"/mcp/"+route+"?ignored=1", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
				require.NoError(t, err)
				req.Header.Set("Authorization", "Bearer "+subject)
				req.Header.Set("Mcp-Session-Id", "session")
				req.Header.Set("Cookie", "ignored=true")
				resp, err := http.DefaultClient.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				require.Equal(t, want, resp.StatusCode)
				body, err := io.ReadAll(resp.Body)
				require.NoError(t, err)
				if want == 200 {
					require.Equal(t, "session", resp.Header.Get("Mcp-Session-Id"))
				}
				return string(body)
			}
			require.Contains(t, call("test", token, 200), `"tools":[]`)
			child := <-received
			claims := decodeJWTPayload(t, child)
			require.Equal(t, "on_behalf", claims["token_exchange"])
			require.Equal(t, []any{target}, claims["resource"])
			require.Equal(t, user, claims["sub"])
			require.Equal(t, id, claims["client_id"])
			require.Equal(t, true, introspect(t, child)["active"])
			call("other", token, 403)
			call("file", token, 200)
			require.True(t, <-received == "test-file-token")
			unknown, otherSecret := registerLinkedCCClient(t, adminHeaders(), true)
			call("test", mint(unknown, otherSecret, resource), 403)
			call("test", mint(agent, secret, resource+"-other"), 403)
			rv := post(t, "/oauth2/token/revoke", map[string]string{"token": token}, nil)
			rv.Body.Close()
			require.Less(t, rv.StatusCode, 300)
			call("test", token, 401)
			call("file", token, 401)
			require.EqualValues(t, 2, calls.Load())
		})
	}
}
