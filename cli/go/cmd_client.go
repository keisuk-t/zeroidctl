package main

import (
	"github.com/spf13/cobra"
)

var clientCols = []column{
	col("ID", "id"),
	col("CLIENT ID", "client_id"),
	col("NAME", "name"),
	col("AUTH METHOD", "token_endpoint_auth_method"),
	colFn("GRANT TYPES", func(m map[string]any) string { return joinList(m, "grant_types") }),
	colFn("SCOPES", func(m map[string]any) string { return joinList(m, "scopes") }),
	col("IDENTITY", "identity_id"),
	colFn("CREATED", func(m map[string]any) string { return ts(m, "created_at") }),
}

var clientCmd = &cobra.Command{
	Use:     "client",
	Aliases: []string{"clients", "oauth-client"},
	Short:   "Manage OAuth2 clients (client_credentials, private_key_jwt, CIBA)",
}

var clientCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Register an OAuth2 client (prints client_secret once when --confidential)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := baseBody(cmd)
		if err != nil {
			return err
		}
		putString(body, cmd, "client-id", "client_id")
		putString(body, cmd, "name", "name")
		putString(body, cmd, "description", "description")
		putBool(body, cmd, "confidential", "confidential")
		putString(body, cmd, "auth-method", "token_endpoint_auth_method")
		putStrings(body, cmd, "grant-types", "grant_types")
		putStrings(body, cmd, "scopes", "scopes")
		putStrings(body, cmd, "redirect-uris", "redirect_uris")
		putInt(body, cmd, "access-token-ttl", "access_token_ttl")
		putInt(body, cmd, "refresh-token-ttl", "refresh_token_ttl")
		putString(body, cmd, "jwks-uri", "jwks_uri")
		putString(body, cmd, "identity-id", "identity_id")
		putStrings(body, cmd, "contacts", "contacts")
		putString(body, cmd, "software-id", "software_id")
		putString(body, cmd, "software-version", "software_version")
		putString(body, cmd, "ciba-endpoint", "client_notification_endpoint")
		putString(body, cmd, "ciba-mode", "backchannel_token_delivery_mode")
		if err := putJSON(body, cmd, "jwks", "jwks"); err != nil {
			return err
		}
		if err := putJSON(body, cmd, "metadata", "metadata"); err != nil {
			return err
		}
		for _, key := range []string{"client_id", "name"} {
			if _, ok := body[key]; !ok {
				return errUsage("--client-id and --name are required")
			}
		}
		out, err := send("POST", "/oauth/clients", body)
		if err != nil {
			return err
		}
		return printResult(out, []map[string]any{clientRow(out)}, append(clientCols,
			col("CLIENT SECRET", "client_secret"), col("NOTE", "note")))
	},
}

// clientRow flattens {client:{...}, client_secret, note} for display.
func clientRow(out any) map[string]any {
	row := mapOf(out)
	if row == nil {
		return map[string]any{}
	}
	if client, ok := row["client"].(map[string]any); ok {
		for key, value := range client {
			if _, exists := row[key]; !exists {
				row[key] = value
			}
		}
	}
	return row
}

var clientGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get an OAuth2 client by ID",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := fetch("/oauth/clients/"+args[0], nil)
		if err != nil {
			return err
		}
		return printResult(body, []map[string]any{clientRow(body)}, clientCols)
	},
}

var clientListCmd = &cobra.Command{
	Use:   "list",
	Short: "List registered OAuth2 clients",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/oauth/clients", "clients", nil, clientCols)
	},
}

var clientRotateSecretCmd = &cobra.Command{
	Use:   "rotate-secret <id>",
	Short: "Rotate an OAuth2 client secret (prints the new secret once)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out, err := send("POST", "/oauth/clients/"+args[0]+"/rotate-secret", nil)
		if err != nil {
			return err
		}
		return printResult(out, []map[string]any{clientRow(out)}, append(clientCols,
			col("CLIENT SECRET", "client_secret")))
	},
}

var clientDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Delete an OAuth2 client",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("DELETE", "/oauth/clients/"+args[0], nil, nil)
	},
}

func init() {
	f := clientCreateCmd.Flags()
	f.String("client-id", "", "globally unique client identifier (required)")
	f.String("name", "", "client display name (required)")
	f.String("description", "", "description")
	f.Bool("confidential", false, "generate a client_secret for M2M flows")
	f.String("auth-method", "", "none|client_secret_basic|client_secret_post|private_key_jwt")
	f.StringSlice("grant-types", nil, "permitted grant types, comma-separated")
	f.StringSlice("scopes", nil, "permitted scopes, comma-separated")
	f.StringSlice("redirect-uris", nil, "allowed redirect URIs (authorization_code clients)")
	f.Int("access-token-ttl", 0, "access token lifetime in seconds")
	f.Int("refresh-token-ttl", 0, "refresh token lifetime in seconds")
	f.String("jwks-uri", "", "URL to the client's public JWK Set")
	f.String("jwks", "", "inline JWK Set as JSON (when no URI available)")
	f.String("identity-id", "", "identity UUID to bind this client to")
	f.StringSlice("contacts", nil, "responsible-party email addresses")
	f.String("software-id", "", "client software identifier")
	f.String("software-version", "", "client software version")
	f.String("ciba-endpoint", "", "HTTPS callback URL for CIBA ping/push mode")
	f.String("ciba-mode", "", "CIBA token delivery mode: poll|ping|push")
	f.String("metadata", "", "arbitrary JSON metadata object")
	dataFlag(clientCreateCmd)
	clientCmd.AddCommand(clientCreateCmd, clientGetCmd, clientListCmd, clientRotateSecretCmd, clientDeleteCmd)
	rootCmd.AddCommand(clientCmd)
}
