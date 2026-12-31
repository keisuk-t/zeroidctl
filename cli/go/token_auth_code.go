package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/spf13/cobra"
)

func authCodeCommand() *cobra.Command {
	cmd := grantCommand("auth-code", "authorization_code", "client-id", "client-secret", "code", "code-verifier", "redirect-uri", "scope")
	cmd.MarkFlagRequired("client-id")
	cmd.Flags().String("listen", "", "receive a code on 127.0.0.1:PORT (default path /callback)")
	cmd.MarkFlagsMutuallyExclusive("listen", "code")
	cmd.MarkFlagsMutuallyExclusive("listen", "code-verifier")
	cmd.MarkFlagsOneRequired("listen", "code")
	return cmd
}

func authorize(cmd *cobra.Command, server string, form url.Values) error {
	address, _ := cmd.Flags().GetString("listen")
	if address == "" {
		if form.Get("code") == "" || form.Get("code_verifier") == "" || form.Get("redirect_uri") == "" {
			return errUsage("exchange requires --code, --code-verifier and --redirect-uri")
		}
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil || host != "127.0.0.1" {
		return errUsage("--listen must be 127.0.0.1:PORT")
	}
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	redirect := form.Get("redirect_uri")
	if redirect == "" {
		redirect = "http://" + listener.Addr().String() + "/callback"
	}
	uri, err := url.Parse(redirect)
	if err != nil || uri.Scheme != "http" || uri.Host != listener.Addr().String() || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" {
		return errUsage("--redirect-uri must match the HTTP loopback listener without query or fragment")
	}
	if uri.Path == "" {
		uri.Path = "/"
	}
	verifier := rand.Text() + rand.Text()
	state := rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	params := query(cmd, "client-id", "client_id", "scope", "scope")
	params.Set("redirect_uri", redirect)
	params.Set("response_type", "code")
	params.Set("state", state)
	params.Set("code_challenge_method", "S256")
	params.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	resources, _ := cmd.Flags().GetStringArray("resource")
	for _, resource := range resources {
		params.Add("resource", resource)
	}

	result := make(chan url.Values, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Method != "GET" || r.Host != uri.Host || r.URL.Path != uri.Path || q.Get("state") != state || (q.Get("code") == "" && q.Get("error") == "") {
			http.Error(w, "Invalid callback", http.StatusBadRequest)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		select {
		case result <- q:
			fmt.Fprintln(w, "Callback received. Return to zeroidctl.")
		default:
			http.Error(w, "Callback already received", http.StatusConflict)
		}
	})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	defer srv.Close()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	fmt.Fprintf(cmd.ErrOrStderr(), "PKCE verifier: %s\nOpen: %s/oauth2/authorize?%s\n", verifier, server, params.Encode())
	select {
	case <-cmd.Context().Done():
		return cmd.Context().Err()
	case <-time.After(5 * time.Minute):
		return errUsage("authorization callback timed out")
	case err := <-done:
		return err
	case q := <-result:
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		if q.Get("error") != "" {
			return errUsage("authorization failed")
		}
		form.Set("redirect_uri", redirect)
		form.Set("code", q.Get("code"))
		form.Set("code_verifier", verifier)
		form.Del("scope")
		return nil
	}
}
