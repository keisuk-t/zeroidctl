package main

import (
	"github.com/spf13/cobra"
)

var apikeyCols = []column{
	col("ID", "id"),
	col("NAME", "name"),
	col("IDENTITY ID", "identity_id"),
	col("STATE", "state"),
	col("PREFIX", "key_prefix"),
	colFn("SCOPES", func(m map[string]any) string { return joinList(m, "scopes") }),
	col("CREATED BY", "created_by"),
	colFn("EXPIRES", func(m map[string]any) string { return ts(m, "expires_at") }),
	colFn("CREATED", func(m map[string]any) string { return ts(m, "created_at") }),
}

var apikeyCmd = &cobra.Command{
	Use:     "apikey",
	Aliases: []string{"apikeys", "api-key"},
	Short:   "Manage API keys (agent credentials for token issuance)",
}

var apikeyCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new API key (prints the key once — store it immediately)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := baseBody(cmd)
		if err != nil {
			return err
		}
		putString(body, cmd, "name", "name")
		putString(body, cmd, "description", "description")
		putString(body, cmd, "identity-id", "identity_id")
		putString(body, cmd, "product", "product")
		putString(body, cmd, "policy", "credential_policy_id")
		putStrings(body, cmd, "scopes", "scopes")
		putString(body, cmd, "environment", "environment")
		putInt(body, cmd, "expires-in-days", "expires_in_days")
		if err := putJSON(body, cmd, "metadata", "metadata"); err != nil {
			return err
		}
		if _, ok := body["name"]; !ok {
			return errUsage("--name is required")
		}
		if _, hasIdentity := body["identity_id"]; !hasIdentity {
			if _, hasProduct := body["product"]; !hasProduct {
				return errUsage("one of --identity-id or --product is required")
			}
		}
		out, err := send("POST", "/api-keys", body)
		if err != nil {
			return err
		}
		return printResult(out, []map[string]any{mapOf(out)}, append(apikeyCols, col("KEY", "key")))
	},
}

var apikeyGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get an API key by ID",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return getPath("/api-keys/"+args[0], apikeyCols)
	},
}

var apikeyListCmd = &cobra.Command{
	Use:   "list",
	Short: "List API keys for the tenant",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/api-keys", "keys", query(cmd,
			"identity-id", "identity_id",
			"identity-type", "identity_type",
			"created-by", "created_by",
			"state", "state",
			"label", "label",
			"product", "product",
			"page", "page",
			"limit", "limit",
		), apikeyCols)
	},
}

var apikeyRevokeCmd = &cobra.Command{
	Use:   "revoke <id>",
	Short: "Revoke an API key",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("POST", "/api-keys/"+args[0]+"/revoke", nil, apikeyCols)
	},
}

func init() {
	f := apikeyCreateCmd.Flags()
	f.String("name", "", "human-readable key name (required)")
	f.String("description", "", "key description")
	f.String("identity-id", "", "identity to link this key to")
	f.String("product", "", "product namespace for key scoping")
	f.String("policy", "", "credential policy ID of the key's own")
	f.StringSlice("scopes", nil, "allowed scopes, comma-separated")
	f.String("environment", "", "live|test (default live)")
	f.Int("expires-in-days", 0, "expiry in days (0 = never)")
	f.String("metadata", "", "arbitrary JSON metadata object")
	dataFlag(apikeyCreateCmd)
	lf := apikeyListCmd.Flags()
	lf.String("identity-id", "", "filter by owning identity ID")
	lf.String("identity-type", "", "filter by identity type")
	lf.String("created-by", "", "filter by attributed user")
	lf.String("state", "", "active|revoked|expired")
	lf.String("label", "", "filter by identity label key:value")
	lf.String("product", "", "filter by product namespace")
	lf.String("page", "", "page number")
	lf.String("limit", "", "items per page (max 100)")
	apikeyCmd.AddCommand(apikeyCreateCmd, apikeyGetCmd, apikeyListCmd, apikeyRevokeCmd)
	rootCmd.AddCommand(apikeyCmd)
}
