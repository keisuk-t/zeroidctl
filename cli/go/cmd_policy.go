package main

import (
	"github.com/spf13/cobra"
)

var policyCols = []column{
	col("ID", "id"),
	col("NAME", "name"),
	colFn("GRANT TYPES", func(m map[string]any) string { return joinList(m, "allowed_grant_types") }),
	colFn("SCOPES", func(m map[string]any) string { return joinList(m, "allowed_scopes") }),
	colFn("RESOURCES", func(m map[string]any) string { return joinList(m, "allowed_resources") }),
	col("MAX TTL", "max_ttl_seconds"),
	col("MAX DEPTH", "max_delegation_depth"),
	col("TRUST", "required_trust_level"),
	col("ACTIVE", "is_active"),
	colFn("EXPIRES", func(m map[string]any) string { return ts(m, "expires_at") }),
	colFn("CREATED", func(m map[string]any) string { return ts(m, "created_at") }),
}

// policyBodyFlags registers the mutable policy fields shared by create and
// update. Only flags the caller sets are sent (see put* helpers).
func policyBodyFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("name", "", "policy name (unique per tenant)")
	f.String("description", "", "policy description")
	f.StringSlice("allowed-grant-types", nil, "permitted grant types, comma-separated")
	f.StringSlice("allowed-scopes", nil, "permitted OAuth scopes, comma-separated")
	f.StringSlice("allowed-resources", nil, "permitted resource URIs (RFC 8707), comma-separated")
	f.StringSlice("user-grant-scopes", nil, "scope cap for tokens acting for a person, comma-separated")
	f.Int("max-ttl", 0, "maximum token TTL in seconds")
	f.Int("max-delegation-depth", 0, "maximum delegation chain depth")
	f.String("required-trust-level", "", "minimum trust level required")
	f.String("required-attestation", "", "minimum attestation level required")
	f.String("jwt-typ", "", "access token JOSE typ: at+jwt or JWT")
	f.String("expires-at", "", "RFC3339 policy expiry")
	dataFlag(cmd)
}

func policyBody(cmd *cobra.Command) (map[string]any, error) {
	body, err := baseBody(cmd)
	if err != nil {
		return nil, err
	}
	putString(body, cmd, "name", "name")
	putString(body, cmd, "description", "description")
	putStrings(body, cmd, "allowed-grant-types", "allowed_grant_types")
	putStrings(body, cmd, "allowed-scopes", "allowed_scopes")
	putStrings(body, cmd, "allowed-resources", "allowed_resources")
	putStrings(body, cmd, "user-grant-scopes", "user_grant_scopes")
	putInt(body, cmd, "max-ttl", "max_ttl_seconds")
	putInt(body, cmd, "max-delegation-depth", "max_delegation_depth")
	putString(body, cmd, "required-trust-level", "required_trust_level")
	putString(body, cmd, "required-attestation", "required_attestation")
	putString(body, cmd, "jwt-typ", "jwt_typ")
	putString(body, cmd, "expires-at", "expires_at")
	return body, nil
}

var policyCmd = &cobra.Command{
	Use:   "policy",
	Short: "Manage credential policies (grant types, scopes, resources, TTL, delegation depth)",
}

var policyCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a credential policy",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := policyBody(cmd)
		if err != nil {
			return err
		}
		if err := requireStrings(body, "name"); err != nil {
			return err
		}
		return actPath("POST", "/credential-policies", body, policyCols)
	},
}

var policyUpdateCmd = &cobra.Command{
	Use:   "update <id>",
	Short: "Update a credential policy (only provided fields are sent)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := policyBody(cmd)
		if err != nil {
			return err
		}
		if changed(cmd, "active") {
			active, _ := cmd.Flags().GetBool("active")
			body["is_active"] = active
		}
		return actPath("PATCH", "/credential-policies/"+args[0], body, policyCols)
	},
}

var policyDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Delete a credential policy",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("DELETE", "/credential-policies/"+args[0], nil, nil)
	},
}

var policyListCmd = &cobra.Command{
	Use:   "list",
	Short: "List credential policies",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/credential-policies", "credential_policies", nil, policyCols)
	},
}

var policyGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get a credential policy",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return getPath("/credential-policies/"+args[0], policyCols)
	},
}

func init() {
	policyBodyFlags(policyCreateCmd)
	policyBodyFlags(policyUpdateCmd)
	policyUpdateCmd.Flags().Bool("active", false, "set is_active (use --active=false to deactivate)")
	policyCmd.AddCommand(policyCreateCmd, policyUpdateCmd, policyDeleteCmd, policyListCmd, policyGetCmd)
	rootCmd.AddCommand(policyCmd)
}
