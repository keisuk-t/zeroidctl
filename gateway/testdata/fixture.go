// Injected only by integration.sh. Keep the real issuer for JWT verification.
package main

import (
	"net/http"
	"net/url"
	"os"
)

type fixture struct{ http.RoundTripper }

func (f fixture) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == os.Getenv("TEST_ISSUER_HOST") {
		server, err := url.Parse(os.Getenv("TEST_SERVER"))
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = server.Scheme, server.Host
		r.Host = server.Host
	}
	return f.RoundTripper.RoundTrip(r)
}
func init() { http.DefaultTransport = fixture{http.DefaultTransport} }
