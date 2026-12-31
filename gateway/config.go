package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

type config struct {
	resources     map[string]string
	Issuer        string     `yaml:"issuer"`
	Resource      string     `yaml:"resource"`
	ClientID      string     `yaml:"clientId"`
	PrivateKey    string     `yaml:"privateKey"`
	WorkloadToken string     `yaml:"workloadToken"`
	Kubernetes    kubeConfig `yaml:"kubernetes"`
	Bindings      []binding  `yaml:"bindings"`
}

type binding struct {
	Account    string     `yaml:"accountId"`
	Project    string     `yaml:"projectId"`
	Requester  string     `yaml:"requester"`
	ClientID   string     `yaml:"clientId"`
	User       string     `yaml:"resolvedUserId"`
	Route      string     `yaml:"route"`
	Resource   string     `yaml:"resource"`
	Credential credential `yaml:"credential"`
}

type credential struct {
	Type           string `yaml:"type"`
	File           string `yaml:"file"`
	Namespace      string `yaml:"namespace"`
	ServiceAccount string `yaml:"serviceAccount"`
	Audience       string `yaml:"audience"`
}

var label = regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")

func validEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "?#") {
		return false
	}
	return u.Scheme == "https" || (u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())
}

func loadConfig(path string) (config, error) {
	var c config
	file, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer file.Close()
	dec := yaml.NewDecoder(file)
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return c, errors.New("expected one configuration document")
	}
	if !validEndpoint(c.Issuer) || !validEndpoint(c.Resource) || c.ClientID == "" || (c.PrivateKey == "") == (c.WorkloadToken == "") || len(c.Bindings) == 0 {
		return c, errors.New("require issuer, resource, clientId, exactly one client credential and bindings")
	}
	c.resources = map[string]string{}
	for i, b := range c.Bindings {
		if b.Account == "" || b.Project == "" || b.Requester == "" || b.ClientID == "" || !label.MatchString(b.Route) || !validEndpoint(b.Resource) || !b.Credential.valid() {
			return c, fmt.Errorf("invalid binding %d", i)
		}
		if prev := c.resources["/mcp/"+b.Route]; prev != "" && prev != b.Resource {
			return c, fmt.Errorf("conflicting route %s", b.Route)
		}
		c.resources["/mcp/"+b.Route] = b.Resource
	}
	return c, nil
}

// ZeroID resolves the user during the exchange. Ambiguous matches fail closed,
// including a user-specific row overlapping a row without a user restriction.
func selectCredential(candidates []binding, user string) *credential {
	var selected *credential
	for _, b := range candidates {
		if b.User != "" && b.User != user {
			continue
		}
		if selected != nil {
			return nil
		}
		selected = &b.Credential
	}
	return selected
}

func (c credential) valid() bool {
	switch c.Type {
	case "zeroid":
		return c == (credential{Type: "zeroid"})
	case "file":
		return c.File != "" && c == (credential{Type: "file", File: c.File})
	case "kubernetes":
		if c.File != "" || c.Audience == "" || len(c.Namespace) > 63 || !label.MatchString(c.Namespace) || len(c.ServiceAccount) > 253 {
			return false
		}
		for _, part := range strings.Split(c.ServiceAccount, ".") {
			if !label.MatchString(part) {
				return false
			}
		}
		return true
	}
	return false
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("expected PEM client key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("expected PKCS#8 P-256 client key")
	}
	return key, nil
}
