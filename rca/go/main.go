// zeroidctl exercises one RCA delegation without exporting bearer tokens.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

type config struct {
	server, issuer, actor, keyPath, kubernetes, grafana, probePath string
}

type summary struct {
	Probe     *probeResult `json:"probe,omitempty"`
	Requester string       `json:"requester"`
	Actor     string       `json:"actor"`
	Audience  string       `json:"audience"`
	Scope     string       `json:"scope"`
	ExpiresAt time.Time    `json:"expiresAt"`
}

func main() {
	var c config
	flag.StringVar(&c.server, "server", "", "ZeroID base URL (defaults to issuer)")
	flag.StringVar(&c.issuer, "issuer", "", "ZeroID issuer URL")
	flag.StringVar(&c.actor, "actor", "", "RCA agent WIMSE URI")
	flag.StringVar(&c.keyPath, "actor-key", "", "RCA agent P-256 PKCS#8 PEM file")
	flag.StringVar(&c.kubernetes, "kubernetes", "", "Kubernetes MCP resource URI")
	flag.StringVar(&c.grafana, "grafana", "", "Grafana MCP resource URI")
	flag.StringVar(&c.probePath, "probe", "", "trusted JSON routes for live read-only MCP checks")
	flag.Parse()
	if c.server == "" {
		c.server = c.issuer
	}
	if flag.NArg() != 0 || c.actor == "" || c.keyPath == "" || c.issuer == "" || c.kubernetes == "" || c.grafana == "" || c.kubernetes == c.grafana {
		flag.Usage()
		os.Exit(2)
	}
	result, err := c.run()
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("expected PEM actor key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("expected PKCS#8 P-256 actor key")
	}
	return key, nil
}

func (c config) assertion(key *ecdsa.PrivateKey) (string, error) {
	now := time.Now()
	token, err := jwt.NewBuilder().Issuer(c.actor).Subject(c.actor).Audience([]string{c.issuer}).
		IssuedAt(now).Expiration(now.Add(time.Minute)).JwtID(rand.Text()).Build()
	if err != nil {
		return "", err
	}
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), key))
	return string(signed), err
}

var client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func fetchKeys(server string) (jwk.Set, error) {
	resp, err := client.Get(server + "/.well-known/jwks.json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS: HTTP %d", resp.StatusCode)
	}
	return jwk.ParseReader(io.LimitReader(resp.Body, 1<<20))
}

func (c config) issue(keys jwk.Set, form url.Values) (string, jwt.Token, error) {
	resp, err := client.PostForm(c.server+"/oauth2/token", form)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	// Never echo response bodies: errors can contain credential material.
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("token endpoint: HTTP %d", resp.StatusCode)
	}
	var body struct {
		AccessToken string `json:"access_token"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body) != nil || body.AccessToken == "" {
		return "", nil, errors.New("missing access token")
	}
	token, err := jwt.Parse([]byte(body.AccessToken), jwt.WithKeySet(keys), jwt.WithIssuer(c.issuer), jwt.WithRequiredClaim("exp"), jwt.WithValidate(true))
	if err != nil {
		return "", nil, errors.New("invalid ZeroID signature, issuer or validity period")
	}
	return body.AccessToken, token, nil
}

func validEndpoint(address string) bool {
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		!(endpoint.Scheme == "https" || (endpoint.Scheme == "http" && slices.Contains([]string{"127.0.0.1", "::1"}, endpoint.Hostname()))) {
		return false
	}
	return true
}

func (c config) run() ([]summary, error) {
	if !validEndpoint(c.server) {
		return nil, errors.New("expected HTTPS server URL (HTTP allowed on loopback)")
	}
	c.server = strings.TrimRight(c.server, "/")
	var trusted routes
	if c.probePath != "" {
		if err := trusted.load(c); err != nil {
			return nil, err
		}
	}
	key, err := readKey(c.keyPath)
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	if err != nil || len(data) > 65536 || len(strings.Fields(string(data))) != 1 {
		return nil, errors.New("provide one Kubernetes ServiceAccount token on stdin")
	}
	keys, err := fetchKeys(c.server)
	if err != nil {
		return nil, err
	}

	resources := []string{c.kubernetes, c.grafana}
	scopes := []string{"kubernetes:read", "grafana:read"}
	parent, root, err := c.issue(keys, url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {strings.TrimSpace(string(data))},
		"resource":              resources,
		"scope":                 {strings.Join(scopes, " ")},
	})
	if err != nil {
		return nil, fmt.Errorf("requester authentication: %w", err)
	}
	requester, _ := root.Subject()
	auth, _ := jwt.Get[string](root, "client_auth")
	audience, _ := root.Audience()
	if requester == "" || auth != "federated_assertion" || !sameValues(audience, resources) || !sameValues(scopeList(root), scopes) {
		return nil, errors.New("unexpected requester identity, authentication, audience or scope")
	}

	var request *admission
	if c.probePath != "" {
		request, err = trusted.admit(root)
		if err != nil {
			return nil, err
		}
	}
	var results []summary
	var children []jwt.Token
	for i, resource := range resources {
		signed, err := c.assertion(key)
		if err != nil {
			return nil, err
		}
		_, child, err := c.issue(keys, url.Values{
			"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
			"subject_token":      {parent},
			"actor_token":        {signed},
			"actor_token_type":   {"urn:ietf:params:oauth:token-type:jwt"},
			"resource":           {resource},
			"scope":              {scopes[i]},
		})
		if err != nil {
			return nil, fmt.Errorf("exchange %s: %w", scopes[i], err)
		}
		result, err := checkChild(root, child, c.actor, resource, scopes[i])
		if err != nil {
			return nil, err
		}
		children = append(children, child)
		results = append(results, result)
	}
	if request != nil {
		for i, child := range children {
			probe, err := request.call(request.id, child, resources[i])
			if err != nil {
				return nil, err
			}
			results[i].Probe = probe
		}
	}
	return results, nil
}

func scopeList(token jwt.Token) []string {
	scope, _ := jwt.Get[string](token, "scope")
	return strings.Fields(scope)
}

func sameValues(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for _, value := range want {
		if !slices.Contains(got, value) {
			return false
		}
	}
	return true
}

func checkChild(root, child jwt.Token, actor, resource, scope string) (summary, error) {
	requester, _ := root.Subject()
	subject, _ := child.Subject()
	act, _ := jwt.Get[map[string]any](child, "act")
	audience, _ := child.Audience()
	expiry, _ := child.Expiration()
	parentExpiry, _ := root.Expiration()
	parentMission, _ := jwt.Get[string](root, "mission_id")
	mission, _ := jwt.Get[string](child, "mission_id")
	if parentMission == "" || parentMission != mission {
		return summary{}, fmt.Errorf("delegation tree mismatch for %s", scope)
	}
	if subject != requester || act["sub"] != actor || !slices.Equal(audience, []string{resource}) ||
		!slices.Equal(scopeList(child), []string{scope}) || expiry.IsZero() || expiry.After(parentExpiry) {
		return summary{}, fmt.Errorf("unexpected delegated claims for %s", scope)
	}
	return summary{Requester: subject, Actor: actor, Audience: resource, Scope: scope, ExpiresAt: expiry.UTC()}, nil
}
