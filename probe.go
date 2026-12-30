package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type route struct {
	Requester           string `json:"requester"`
	ClientID            string `json:"clientId"`
	Namespace           string `json:"namespace"`
	OrgID               int64  `json:"orgId"`
	KubernetesTokenFile string `json:"kubernetesTokenFile"`
	GrafanaTokenFile    string `json:"grafanaTokenFile"`
}

type routes struct {
	Server     string  `json:"server"`
	Issuer     string  `json:"issuer"`
	Actor      string  `json:"actor"`
	Kubernetes string  `json:"kubernetes"`
	Grafana    string  `json:"grafana"`
	Bindings   []route `json:"bindings"`
}

type probeResult struct {
	RequestID string `json:"requestId"`
	Tool      string `json:"tool"`
	Namespace string `json:"namespace,omitempty"`
	OrgID     int64  `json:"orgId,omitempty"`
}

// A CLI invocation owns one admission. Keep the verified root (including
// mission_id) with its route for the lifetime of this request only.
type admission struct {
	id                         string
	root                       jwt.Token
	binding                    route
	actor, kubernetes, grafana string
}

func (trusted *routes) load(c config) error {
	data, err := os.ReadFile(c.probePath)
	if err != nil {
		return err
	}
	if json.Unmarshal(data, trusted) != nil || trusted.Server != c.server || trusted.Issuer != c.issuer || trusted.Actor != c.actor ||
		trusted.Kubernetes != c.kubernetes || trusted.Grafana != c.grafana ||
		!validEndpoint(c.kubernetes) || !validEndpoint(c.grafana) {
		return errors.New("invalid MCP configuration or untrusted target")
	}
	return nil
}

func (trusted routes) admit(root jwt.Token) (*admission, error) {
	requester, _ := root.Subject()
	clientID, _ := jwt.Get[string](root, "client_id")
	var match *route
	for _, b := range trusted.Bindings {
		if b.Requester != requester || b.ClientID != clientID {
			continue
		}
		if match != nil {
			return nil, errors.New("ambiguous requester binding")
		}
		match = &b
	}
	if match == nil || !matchesNamespace(clientID, match.Namespace) || match.OrgID <= 0 ||
		match.KubernetesTokenFile == "" || match.GrafanaTokenFile == "" {
		return nil, errors.New("missing or incomplete requester binding")
	}
	return &admission{
		id: rand.Text(), root: root, binding: *match,
		actor: trusted.Actor, kubernetes: trusted.Kubernetes, grafana: trusted.Grafana,
	}, nil
}

// ZeroID federated client IDs are <issuer>#<service account subject>.
func matchesNamespace(clientID, namespace string) bool {
	issuer, subject, ok := strings.Cut(clientID, "#")
	parts := strings.Split(subject, ":")
	return ok && issuer != "" && namespace != "" && len(parts) == 4 &&
		parts[0] == "system" && parts[1] == "serviceaccount" && parts[2] == namespace && parts[3] != ""
}

// Only tokens verified by issue enter this in-process proxy. Tool names,
// arguments and credentials come exclusively from the admitted route.
func (a *admission) call(id string, child jwt.Token, target string) (*probeResult, error) {
	if id != a.id || jwt.Validate(child) != nil {
		return nil, errors.New("invalid RCA request or expired token")
	}
	result := &probeResult{RequestID: id}
	var scope, path string
	args := map[string]any{}
	switch target {
	case a.kubernetes:
		scope, path = "kubernetes:read", a.binding.KubernetesTokenFile
		result.Tool = "pods_list_in_namespace"
		result.Namespace = a.binding.Namespace
		args["namespace"] = result.Namespace
		args["limit"] = 1
	case a.grafana:
		scope, path = "grafana:read", a.binding.GrafanaTokenFile
		result.Tool = "search_folders"
		result.OrgID = a.binding.OrgID
		args["query"] = ""
	default:
		return nil, errors.New("unknown MCP target")
	}
	if _, err := checkChild(a.root, child, a.actor, target, scope); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("cannot read MCP credential")
	}
	token := strings.TrimSpace(string(data))
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("invalid MCP credential")
	}
	headers := http.Header{}
	if target == a.kubernetes {
		headers.Set("Authorization", "Bearer "+token)
	} else {
		headers.Set("X-Grafana-Service-Account-Token", token)
		headers.Set("X-Grafana-Org-Id", strconv.FormatInt(result.OrgID, 10))
	}
	expiry, _ := child.Expiration()
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	if err := readTool(ctx, target, headers, result.Tool, args); err != nil {
		return nil, fmt.Errorf("%s: %w", result.Tool, err)
	}
	return result, nil
}

type credentialTransport struct{ headers http.Header }

func (t credentialTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := req.Clone(req.Context())
	for key, values := range t.headers {
		out.Header.Set(key, values[0])
	}
	return http.DefaultTransport.RoundTrip(out)
}

func readTool(ctx context.Context, endpoint string, headers http.Header, tool string, args map[string]any) error {
	// A fresh session prevents credentials and MCP session IDs crossing requests.
	transport := &mcp.StreamableClientTransport{
		Endpoint: endpoint, DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: credentialTransport{headers}, CheckRedirect: client.CheckRedirect, Timeout: 15 * time.Second},
	}
	caller := mcp.NewClient(&mcp.Implementation{Name: "zeroidctl", Version: "1"}, &mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
	session, err := caller.Connect(ctx, transport, nil)
	if err != nil {
		return errors.New("MCP connection failed")
	}
	defer session.Close()
	response, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil || response.IsError {
		return errors.New("MCP read failed")
	}
	return nil
}
