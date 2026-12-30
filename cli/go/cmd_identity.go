package main

import (
	"net/url"

	"github.com/spf13/cobra"
)

var identityCols = []column{
	col("ID", "id"),
	col("EXTERNAL ID", "external_id"),
	col("NAME", "name"),
	col("TYPE", "identity_type"),
	col("SUB TYPE", "sub_type"),
	col("STATUS", "status"),
	col("TRUST", "trust_level"),
	col("ORIGIN", "origin"),
	col("OWNER", "owner_user_id"),
	col("POLICY", "credential_policy_id"),
	col("WIMSE URI", "wimse_uri"),
	colFn("EXPIRES", func(m map[string]any) string { return ts(m, "expires_at") }),
}

// identityBodyFlags registers the fields shared by create and update.
func identityBodyFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("external-id", "", "unique external identifier within the project")
	f.String("name", "", "human-readable name")
	f.String("owner-user-id", "", "user ID of the identity owner")
	f.String("type", "", "identity type: agent|application|mcp_server|service")
	f.String("sub-type", "", "identity sub-type (orchestrator, tool_agent, code_agent, ...)")
	f.String("trust-level", "", "trust level: unverified|verified_third_party|first_party")
	f.String("policy", "", "credential policy ID (authority ceiling)")
	f.StringSlice("allowed-scopes", nil, "absolute scope ceiling, comma-separated")
	f.String("public-key-file", "", "PEM SPKI public key file (P-256/P-384/RSA/ML-DSA)")
	f.String("framework", "", "agent framework (e.g. langchain)")
	f.String("version", "", "agent version")
	f.String("publisher", "", "agent publisher")
	f.String("description", "", "description")
	f.String("labels", "", "labels as a JSON object")
	f.String("metadata", "", "metadata as a JSON object")
	f.String("capabilities", "", "capabilities as a JSON array")
	f.String("expires-at", "", "RFC3339 timestamp after which the identity is auto-deactivated")
	dataFlag(cmd)
}

func identityBody(cmd *cobra.Command) (map[string]any, error) {
	body, err := baseBody(cmd)
	if err != nil {
		return nil, err
	}
	putString(body, cmd, "external-id", "external_id")
	putString(body, cmd, "name", "name")
	putString(body, cmd, "owner-user-id", "owner_user_id")
	putString(body, cmd, "type", "identity_type")
	putString(body, cmd, "sub-type", "sub_type")
	putString(body, cmd, "trust-level", "trust_level")
	putString(body, cmd, "policy", "credential_policy_id")
	putStrings(body, cmd, "allowed-scopes", "allowed_scopes")
	putString(body, cmd, "framework", "framework")
	putString(body, cmd, "version", "version")
	putString(body, cmd, "publisher", "publisher")
	putString(body, cmd, "description", "description")
	putString(body, cmd, "expires-at", "expires_at")
	for _, pair := range [][2]string{{"labels", "labels"}, {"metadata", "metadata"}, {"capabilities", "capabilities"}} {
		if err := putJSON(body, cmd, pair[0], pair[1]); err != nil {
			return nil, err
		}
	}
	if err := putFile(body, cmd, "public-key-file", "public_key_pem"); err != nil {
		return nil, err
	}
	return body, nil
}

// identityListQuery maps the list filter flags to query parameters.
func identityListQuery(cmd *cobra.Command) url.Values {
	return query(cmd,
		"type", "identity_type",
		"trust-level", "trust_level",
		"status", "status",
		"search", "search",
		"label", "label",
		"active", "is_active",
		"origin", "origin",
		"owner-user-id", "owner_user_id",
		"ownerless", "ownerless",
		"parent", "parent_identity_id",
		"identity-class", "identity_class",
		"limit", "limit",
		"offset", "offset",
	)
}

func identityListFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("type", "", "filter by identity type (comma-separated ok)")
	f.String("trust-level", "", "filter by trust level")
	f.String("status", "", "filter by lifecycle status (e.g. discovered,active)")
	f.String("search", "", "search name or external_id")
	f.String("label", "", "filter by label key:value")
	f.String("active", "", "filter by active status (true/false)")
	f.String("origin", "", `filter by provenance (e.g. okta, or "external")`)
	f.String("owner-user-id", "", "filter by owner user ID")
	f.String("ownerless", "", "filter identities with no owner (true/false)")
	f.String("parent", "", "filter to direct children of this identity ID")
	f.String("identity-class", "", "filter by class: custom or code_agent")
	f.String("limit", "", "items per page (max 100)")
	f.String("offset", "", "pagination offset")
}

var identityCmd = &cobra.Command{
	Use:     "identity",
	Aliases: []string{"identities"},
	Short:   "Manage identities (register, keys, lifecycle, discovered adoption)",
}

var identityCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Register a new identity",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := identityBody(cmd)
		if err != nil {
			return err
		}
		return actPath("POST", "/identities", body, identityCols)
	},
}

var identityUpdateCmd = &cobra.Command{
	Use:   "update <id>",
	Short: "Update mutable identity fields (only provided fields are sent)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := identityBody(cmd)
		if err != nil {
			return err
		}
		putString(body, cmd, "status", "status")
		return actPath("PATCH", "/identities/"+args[0], body, identityCols)
	},
}

var identityDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Deactivate an identity and every identity below it (soft delete)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("DELETE", "/identities/"+args[0], nil, identityCols)
	},
}

var identityExpireCmd = &cobra.Command{
	Use:   "expire <id>",
	Short: "Expire an active identity (revokes credentials and API keys)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("POST", "/identities/"+args[0]+"/expire", nil, identityCols)
	},
}

var identityAdoptCmd = &cobra.Command{
	Use:   "adopt <id>",
	Short: "Adopt a discovered identity (assign an owner; discovered -> pending)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]any{}
		putString(body, cmd, "owner-user-id", "owner_user_id")
		putString(body, cmd, "policy", "credential_policy_id")
		if _, ok := body["owner_user_id"]; !ok {
			return errUsage("--owner-user-id is required")
		}
		return actPath("POST", "/identities/"+args[0]+"/adopt", body, identityCols)
	},
}

var identityDismissCmd = &cobra.Command{
	Use:   "dismiss <id>",
	Short: "Dismiss a discovered identity, or revert an adoption (pending -> discovered)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]any{}
		putString(body, cmd, "return-to-project", "return_to_project_id")
		return actPath("POST", "/identities/"+args[0]+"/dismiss", body, identityCols)
	},
}

var identityOffboardCmd = &cobra.Command{
	Use:   "offboard",
	Short: "Offboard a human: deactivate every identity they own and cascade-revoke credentials",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body := map[string]any{}
		putString(body, cmd, "owner-user-id", "owner_user_id")
		putString(body, cmd, "reason", "reason")
		if _, ok := body["owner_user_id"]; !ok {
			return errUsage("--owner-user-id is required")
		}
		return actPath("POST", "/identities/offboard-by-owner", body, nil)
	},
}

var identityListCmd = &cobra.Command{
	Use:   "list",
	Short: "List identities (use --status discovered for unadopted rows)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/identities", "identities", identityListQuery(cmd), identityCols)
	},
}

var identityGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get an identity by ID",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return getPath("/identities/"+args[0], identityCols)
	},
}

var identityByWimseCmd = &cobra.Command{
	Use:   "by-wimse <uri>",
	Short: "Resolve an identity by its WIMSE/SPIFFE URI",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := fetch("/identities/by-wimse", url.Values{"wimse_uri": {args[0]}})
		if err != nil {
			return err
		}
		return printObject(body, identityCols)
	},
}

var identitySchemaCmd = &cobra.Command{
	Use:   "schema",
	Short: "Show the identity type schema (valid types, sub-types, trust levels, statuses)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := fetch("/identities/schema", nil)
		if err != nil {
			return err
		}
		return printJSON(body)
	},
}

var identityClientsCmd = &cobra.Command{
	Use:   "clients <id>",
	Short: "List the OAuth2 clients linked to an identity",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return listPath("/identities/"+args[0]+"/oauth-clients", "clients", nil, clientCols)
	},
}

var identityUnlinkClientCmd = &cobra.Command{
	Use:   "unlink-client <identity-id> <client-uuid>",
	Short: "Delete an OAuth2 client linked to an identity",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("DELETE", "/identities/"+args[0]+"/oauth-clients/"+args[1], nil, nil)
	},
}

var userCmd = &cobra.Command{
	Use:   "user",
	Short: "Operations on human principals",
}

var userRevokeCmd = &cobra.Command{
	Use:   "revoke <subject>",
	Short: "Revoke every chain acting for a person (omit --issuer to cover all issuers)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]any{}
		putString(body, cmd, "issuer", "issuer")
		putString(body, cmd, "reason", "reason")
		return actPath("POST", "/users/"+args[0]+"/revoke", body, nil)
	},
}

func init() {
	identityBodyFlags(identityCreateCmd)
	identityBodyFlags(identityUpdateCmd)
	identityCreateCmd.MarkFlagRequired("external-id")
	identityCreateCmd.MarkFlagRequired("owner-user-id")
	identityUpdateCmd.Flags().String("status", "", "identity status: pending|active|suspended|deactivated")
	identityAdoptCmd.Flags().String("owner-user-id", "", "human owner to make accountable (required)")
	identityAdoptCmd.Flags().String("policy", "", "credential policy ID to assign at adoption")
	identityDismissCmd.Flags().String("return-to-project", "", "project the pending identity returns to as discovered")
	identityOffboardCmd.Flags().String("owner-user-id", "", "stable user ID of the offboarded human (required)")
	identityOffboardCmd.Flags().String("reason", "", "audit reason (default owner_deactivated)")
	identityListFlags(identityListCmd)
	userRevokeCmd.Flags().String("issuer", "", "revoke only this issuer's chains (omit for all issuers)")
	userRevokeCmd.Flags().String("reason", "", "audit reason (default principal_revoked)")
	identityCmd.AddCommand(
		identityCreateCmd, identityUpdateCmd, identityDeleteCmd, identityExpireCmd,
		identityAdoptCmd, identityDismissCmd, identityOffboardCmd,
		identityListCmd, identityGetCmd, identityByWimseCmd, identitySchemaCmd,
		identityClientsCmd, identityUnlinkClientCmd,
	)
	userCmd.AddCommand(userRevokeCmd)
	rootCmd.AddCommand(identityCmd, userCmd)
}
