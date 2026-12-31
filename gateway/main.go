package main

import (
	"crypto/ecdsa"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/highflame-ai/zeroid/pkg/authjwt"
)

type gateway struct {
	cfg      config
	key      *ecdsa.PrivateKey
	verifier *authjwt.Verifier
	client   *http.Client
	kube     *http.Client
}

func run() error {
	path := flag.String("config", "gateway.yaml", "YAML or JSON configuration")
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP listen address")
	flag.Parse()
	cfg, err := loadConfig(*path)
	if err != nil {
		return err
	}
	g := &gateway{cfg: cfg, client: boundedClient(nil)}
	if cfg.PrivateKey != "" {
		g.key, err = readKey(cfg.PrivateKey)
		if err != nil {
			return err
		}
	}
	for _, b := range cfg.Bindings {
		if b.Credential.Type == "kubernetes" {
			g.kube, err = cfg.Kubernetes.client()
			if err != nil {
				return err
			}
			break
		}
	}
	g.verifier, err = authjwt.NewVerifier(authjwt.VerifierConfig{
		Issuer: cfg.Issuer, JWKSURL: strings.TrimSuffix(cfg.Issuer, "/") + "/.well-known/jwks.json",
		JWKSOptions: []authjwt.JWKSOption{authjwt.WithHTTPClient(g.client)},
	})
	if err != nil {
		return err
	}
	defer g.verifier.Close()
	server := http.Server{Addr: *listen, Handler: g,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: time.Minute,
	}
	return server.ListenAndServe()
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(); err != nil {
		slog.Error("gateway startup failed", "error", err)
		os.Exit(1)
	}
}

func sameOrigin(resource, origin string) bool {
	endpoint, _ := url.Parse(resource)
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || strings.ContainsAny(origin, "?#") || u.Scheme != endpoint.Scheme {
		return false
	}
	defaultPort := ":443"
	if u.Scheme == "http" {
		defaultPort = ":80"
	}
	return strings.EqualFold(strings.TrimSuffix(u.Host, defaultPort), strings.TrimSuffix(endpoint.Host, defaultPort))
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var parent authjwt.Claims
	resource := g.cfg.resources[r.URL.Path]
	var act *authjwt.ActorClaims
	var mission string
	audit := func(status int) {
		slog.Info("mcp", "status", status, "mission_id", mission, "parent_jti", parent.JWTID, "act", act,
			"sub", parent.Subject, "client_id", parent.ClientID(), "resource", resource)
	}
	reject := func(code int) {
		audit(code)
		if code == 401 {
			w.Header().Set("WWW-Authenticate", "Bearer")
		}
		http.Error(w, http.StatusText(code), code)
	}
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		if len(origins) != 1 || !sameOrigin(g.cfg.Resource, origins[0]) {
			reject(403)
			return
		}
	}
	switch r.Method {
	case "GET", "POST", "DELETE":
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		reject(405)
		return
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if len(r.Header.Values("Authorization")) != 1 || !strings.EqualFold(scheme, "Bearer") || token == "" {
		reject(401)
		return
	}
	claims, err := g.verifier.Verify(r.Context(), token)
	if err != nil {
		reject(401)
		return
	}
	parent = *claims
	mission, act = parent.MissionID, parent.ActorClaims
	if _, bound := parent.GetCustom("cnf"); bound || parent.JWTID == "" || parent.RequireResource(g.cfg.Resource) != nil {
		reject(403)
		return
	}

	var candidates []binding
	for _, b := range g.cfg.Bindings {
		if r.URL.Path == "/mcp/"+b.Route && parent.Subject == b.Requester && parent.ClientID() == b.ClientID &&
			parent.AccountID == b.Account && parent.ProjectID == b.Project {
			candidates = append(candidates, b)
		}
	}
	if len(candidates) == 0 {
		reject(403)
		return
	}
	bearer, child, err := g.exchange(r.Context(), token, resource, claims)
	if errors.Is(err, denied) {
		reject(401)
		return
	}
	if err != nil {
		reject(502)
		return
	}
	mission, act = child.MissionID, child.ActorClaims
	selected := selectCredential(candidates, child.ResolvedUserID())
	if selected == nil {
		reject(403)
		return
	}
	switch selected.Type {
	case "zeroid":
	// Forward the verified exchange result.
	case "file":
		bearer, err = readToken(selected.File)
	case "kubernetes":
		bearer, err = g.serviceAccountToken(r.Context(), *selected)
	default:
		reject(403)
		return
	}
	if err != nil {
		reject(502)
		return
	}
	proxyMCP(w, r, resource, bearer, audit, reject)
}

func proxyMCP(w http.ResponseWriter, r *http.Request, resource, bearer string, audit, reject func(int)) {
	target, _ := url.Parse(resource)
	proxy := httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL = target
			p.Out.Host = target.Host
			headers := make(http.Header)
			for _, name := range []string{"Accept", "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-ID", "Origin"} {
				for _, value := range p.Out.Header.Values(name) {
					headers.Add(name, value)
				}
			}
			headers.Set("Authorization", "Bearer "+bearer)
			p.Out.Header = headers
			p.Out.Trailer = nil
		},
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			audit(resp.StatusCode)
			resp.Header.Del("Set-Cookie")
			return nil
		},
		ErrorHandler: func(http.ResponseWriter, *http.Request, error) { reject(502) },
	}
	proxy.ServeHTTP(w, r)
}
