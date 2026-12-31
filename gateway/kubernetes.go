package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type kubeConfig struct {
	Server    string `yaml:"server"`
	CAFile    string `yaml:"caFile"`
	TokenFile string `yaml:"tokenFile"`
}

func (k kubeConfig) client() (*http.Client, error) {
	if !validEndpoint(k.Server) || !strings.HasPrefix(k.Server, "https://") || k.TokenFile == "" {
		return nil, errors.New("require HTTPS Kubernetes server and tokenFile")
	}
	data, err := os.ReadFile(k.CAFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, errors.New("invalid Kubernetes CA")
	}
	transport := &http.Transport{}
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return boundedClient(transport), nil
}

func (g *gateway) serviceAccountToken(ctx context.Context, c credential) (string, error) {
	k := g.cfg.Kubernetes
	token, err := readToken(k.TokenFile)
	if err != nil {
		return "", err
	}
	endpoint := fmt.Sprintf("%s/api/v1/namespaces/%s/serviceaccounts/%s/token", strings.TrimSuffix(k.Server, "/"), c.Namespace, c.ServiceAccount)
	body, err := json.Marshal(map[string]any{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
		"spec": map[string]any{"audiences": []string{c.Audience}, "expirationSeconds": 600},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := g.kube.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 201 && resp.StatusCode != 200 {
		return "", errors.New("TokenRequest rejected")
	}
	var result struct {
		Status struct {
			Token               string
			ExpirationTimestamp time.Time
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result); err != nil {
		return "", err
	}
	expires := result.Status.ExpirationTimestamp
	if result.Status.Token == "" || !expires.After(time.Now()) || expires.After(time.Now().Add(11*time.Minute)) {
		return "", errors.New("invalid TokenRequest result")
	}
	return result.Status.Token, nil
}
