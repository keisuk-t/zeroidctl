package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

const tokenPath = "/oauth2/token"

type tokenClient struct {
	server string
	proof  func(string) (string, error)
}

func newTokenClient(cmd *cobra.Command) (*tokenClient, error) {
	s, err := resolve()
	if err != nil {
		return nil, err
	}
	if s.server == "" {
		return nil, errUsage("token needs --server, ZEROID_SERVER or a config profile")
	}
	c := &tokenClient{server: s.server}
	if path, _ := cmd.Flags().GetString("dpop-key"); path != "" {
		c.proof, err = loadDPoP(path)
		if err != nil {
			return nil, err
		}
	}
	return c, nil
}

type oauthError struct {
	status int
	Code   string `json:"error"`
}

func (e *oauthError) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("HTTP %d", e.status)
	}
	return fmt.Sprintf("HTTP %d: %q", e.status, e.Code)
}

// Public OAuth endpoints take forms and must not inherit admin credentials.
func (c *tokenClient) post(ctx context.Context, path string, form url.Values) (map[string]any, error) {
	address := c.server + path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.proof != nil {
		proof, err := c.proof(address)
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", proof)
	}
	resp, err := client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		failure := &oauthError{status: resp.StatusCode}
		_ = json.Unmarshal(data, failure)
		return nil, failure
	}
	var out map[string]any
	if err := decodeJSON(data, &out); err != nil || out == nil {
		// RFC 7009 clients ignore the response body on successful revocation.
		if path == tokenPath+"/revoke" {
			return map[string]any{"revoked": true}, nil
		}
		return nil, fmt.Errorf("invalid JSON response from %s", path)
	}
	return out, nil
}

func printToken(cmd *cobra.Command, out map[string]any, fields ...string) error {
	if raw, _ := cmd.Flags().GetBool("json"); raw {
		return printJSON(out)
	}
	var cols []column
	for _, field := range fields {
		cols = append(cols, col(field, field))
	}
	return printObject(out, cols)
}

func init() {
	token := &cobra.Command{Use: "token", Short: "Issue, inspect and revoke OAuth tokens"}
	token.PersistentFlags().Bool("json", false, "print the complete JSON response")
	token.PersistentFlags().String("dpop-key", "", "DPoP signing key (P-256 private PEM)")
	rootCmd.AddCommand(token)

	issue := &cobra.Command{Use: "issue", Short: "Obtain a token from ZeroID"}
	issue.PersistentFlags().StringArray("resource", nil, "RFC 8707 resource URI (repeatable)")
	issue.PersistentFlags().String("access-token-alg", "", "access token signing algorithm (e.g. ML-DSA-65)")
	token.AddCommand(issue)

	credentials := grantCommand("client-credentials", "client_credentials", "client-id", "client-secret", "client-assertion", "scope", "audience")
	credentials.MarkFlagsOneRequired("client-secret", "client-assertion")
	credentials.MarkFlagsMutuallyExclusive("client-secret", "client-assertion")
	credentials.Flags().Lookup("client-assertion").Usage = "signed JWT for federated client authentication"
	bearer := grantCommand("jwt-bearer", "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion", "scope")
	bearer.MarkFlagRequired("assertion")
	key := grantCommand("api-key", "api_key", "api-key", "scope")
	key.MarkFlagRequired("api-key")
	exchange := grantCommand("exchange", "urn:ietf:params:oauth:grant-type:token-exchange", "subject-token", "subject-token-type", "actor-token", "actor-token-type", "scope", "audience")
	exchange.MarkFlagRequired("subject-token")
	refresh := grantCommand("refresh", "refresh_token", "refresh-token", "client-id", "client-secret", "scope")
	refresh.MarkFlagRequired("refresh-token")
	issue.AddCommand(credentials, bearer, key, exchange, refresh, cibaCommand(), authCodeCommand())

	inspect := &cobra.Command{Use: "introspect <token>", Short: "Inspect an OAuth token", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return tokenAction(cmd, args[0], "active", "client_id", "sub", "scope", "token_type", "exp", "aud", "iss")
	}}
	revoke := &cobra.Command{Use: "revoke <token>", Short: "Revoke an OAuth token", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		return tokenAction(cmd, args[0], "revoked")
	}}
	revoke.Flags().String("token-type-hint", "", "access_token or refresh_token")
	token.AddCommand(inspect, revoke)
}

func tokenAction(cmd *cobra.Command, token string, fields ...string) error {
	c, err := newTokenClient(cmd)
	if err != nil {
		return err
	}
	form := query(cmd, "token-type-hint", "token_type_hint")
	form.Set("token", token)
	out, err := c.post(cmd.Context(), tokenPath+"/"+cmd.Name(), form)
	if err != nil {
		return err
	}
	return printToken(cmd, out, fields...)
}

func grantCommand(name, grant string, names ...string) *cobra.Command {
	cmd := &cobra.Command{Use: name, Short: "Request the " + grant + " grant", Args: cobra.NoArgs}
	var pairs []string
	for _, name := range names {
		field := strings.ReplaceAll(name, "-", "_")
		cmd.Flags().String(name, "", "OAuth "+field)
		pairs = append(pairs, name, field)
	}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		form := query(cmd, pairs...)
		for field := range form {
			if strings.TrimSpace(form.Get(field)) == "" {
				return fmt.Errorf("--%s cannot be empty", strings.ReplaceAll(field, "_", "-"))
			}
		}
		c, err := newTokenClient(cmd)
		if err != nil {
			return err
		}
		if grant == "client_credentials" {
			if form.Has("client_assertion") {
				form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			} else if !form.Has("client_id") {
				return errUsage("--client-secret requires --client-id")
			}
		}
		if grant == "authorization_code" {
			if err := authorize(cmd, c.server, form); err != nil {
				return err
			}
		}
		if grant == cibaGrant {
			return runCIBA(cmd, c, form)
		}
		form.Set("grant_type", grant)
		addTokenOptions(cmd, form)
		out, err := c.post(cmd.Context(), tokenPath, form)
		if err != nil {
			return err
		}
		return printIssuedToken(cmd, out)
	}
	return cmd
}

func addTokenOptions(cmd *cobra.Command, form url.Values) {
	if alg, _ := cmd.Flags().GetString("access-token-alg"); alg != "" {
		form.Set("access_token_signed_response_alg", alg)
	}
	resources, _ := cmd.Flags().GetStringArray("resource")
	for _, resource := range resources {
		form.Add("resource", resource)
	}
}

func printIssuedToken(cmd *cobra.Command, out map[string]any) error {
	return printToken(cmd, out, "access_token", "expires_in", "token_type", "scope", "refresh_token", "issued_token_type")
}
