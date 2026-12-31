package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Load once per invocation, but sign a fresh proof for each POST, including polls.
func loadDPoP(path string) (func(string) (string, error), error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errUsage("expected a PEM private key for --dpop-key")
	}
	var key *ecdsa.PrivateKey
	switch block.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var parsed any
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = parsed.(*ecdsa.PrivateKey)
	}
	if err != nil || key == nil || key.Curve != elliptic.P256() {
		return nil, errUsage("--dpop-key requires a P-256 private key (SEC1 or PKCS#8 PEM)")
	}
	opts := new(jose.SignerOptions).WithType("dpop+jwt").WithHeader("jwk", jose.JSONWebKey{Key: &key.PublicKey})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, opts)
	if err != nil {
		return nil, err
	}
	return func(address string) (string, error) {
		payload, err := json.Marshal(map[string]any{"htm": "POST", "htu": address, "iat": time.Now().Unix(), "jti": rand.Text()})
		if err != nil {
			return "", err
		}
		proof, err := signer.Sign(payload)
		if err != nil {
			return "", err
		}
		return proof.CompactSerialize()
	}, nil
}
