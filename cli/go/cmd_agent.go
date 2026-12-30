package main

import (
	"github.com/spf13/cobra"
)

var agentCols = []column{
	col("ID", "id"),
	col("EXTERNAL ID", "external_id"),
	col("NAME", "name"),
	col("TYPE", "identity_type"),
	col("SUB TYPE", "sub_type"),
	col("STATUS", "status"),
	col("TRUST", "trust_level"),
	col("OWNER", "owner_user_id"),
	col("WIMSE URI", "wimse_uri"),
	colFn("EXPIRES", func(m map[string]any) string { return ts(m, "expires_at") }),
}

func agentBodyFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("name", "", "human-readable agent name")
	f.String("external-id", "", "unique external identifier within the project")
	f.String("created-by", "", "user ID of the creator, who becomes the owner")
	f.String("type", "", "identity type: agent|application|mcp_server|service")
	f.String("sub-type", "", "operational role (orchestrator, code_agent, approval_channel, ...)")
	f.String("trust-level", "", "unverified|verified_third_party|first_party")
	f.String("framework", "", "agent framework (e.g. langchain, mcp)")
	f.String("version", "", "agent version")
	f.String("publisher", "", "agent publisher")
	f.String("description", "", "description")
	f.StringSlice("allowed-scopes", nil, "absolute scope ceiling, comma-separated")
	f.String("policy", "", "credential policy ID (defaults to tenant default)")
	f.String("apikey-policy", "", "narrower credential policy ID for the auto-created API key")
	f.String("public-key-file", "", "PEM SPKI public key file (jwt_bearer / token_exchange)")
	f.String("labels", "", "labels as a JSON object")
	f.String("metadata", "", "metadata as a JSON object")
	f.String("capabilities", "", "capabilities as a JSON array")
	f.String("expires-at", "", "RFC3339 timestamp bounding the agent and its bootstrap key")
	dataFlag(cmd)
}

func agentBody(cmd *cobra.Command) (map[string]any, error) {
	body, err := baseBody(cmd)
	if err != nil {
		return nil, err
	}
	putString(body, cmd, "name", "name")
	putString(body, cmd, "external-id", "external_id")
	putString(body, cmd, "created-by", "created_by")
	putString(body, cmd, "type", "identity_type")
	putString(body, cmd, "sub-type", "sub_type")
	putString(body, cmd, "trust-level", "trust_level")
	putString(body, cmd, "framework", "framework")
	putString(body, cmd, "version", "version")
	putString(body, cmd, "publisher", "publisher")
	putString(body, cmd, "description", "description")
	putStrings(body, cmd, "allowed-scopes", "allowed_scopes")
	putString(body, cmd, "policy", "credential_policy_id")
	putString(body, cmd, "apikey-policy", "api_key_credential_policy_id")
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

var agentCmd = &cobra.Command{
	Use:     "agent",
	Aliases: []string{"agents"},
	Short:   "Manage agents via the registry (identity + API key in one step)",
}

var agentRegisterCmd = &cobra.Command{
	Use:   "register",
	Short: "Register a new agent (creates identity + API key atomically; prints the key once)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := agentBody(cmd)
		if err != nil {
			return err
		}
		out, err := send("POST", "/agents/register", body)
		if err != nil {
			return err
		}
		return printResult(out, []map[string]any{agentRegisterRow(out)}, registerCols)
	},
}

// agentRegisterRow flattens {identity:{...}, api_key} for display.
func agentRegisterRow(out any) map[string]any {
	row := mapOf(out)
	if row == nil {
		return map[string]any{}
	}
	if identity, ok := row["identity"].(map[string]any); ok {
		for key, value := range identity {
			if _, exists := row[key]; !exists {
				row[key] = value
			}
		}
	}
	return row
}

var registerCols = []column{
	col("ID", "id"),
	col("EXTERNAL ID", "external_id"),
	col("NAME", "name"),
	col("STATUS", "status"),
	col("WIMSE URI", "wimse_uri"),
	col("API KEY", "api_key"),
}

var agentGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get an agent by identity ID",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return getPath("/agents/registry/"+args[0], agentCols)
	},
}

var agentListCmd = &cobra.Command{
	Use:   "list",
	Short: "List agents for the tenant",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/agents/registry", "agents", identityListQuery(cmd), agentCols)
	},
}

var agentFacetsCmd = &cobra.Command{
	Use:   "facets",
	Short: "Get aggregated filter counts for identity dimensions",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := fetch("/agents/registry/facets", nil)
		if err != nil {
			return err
		}
		return printJSON(body)
	},
}

var agentUpdateCmd = &cobra.Command{
	Use:   "update <id>",
	Short: "Update mutable agent fields",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := agentBody(cmd)
		if err != nil {
			return err
		}
		putString(body, cmd, "status", "status")
		return actPath("PATCH", "/agents/registry/"+args[0], body, agentCols)
	},
}

var agentActivateCmd = &cobra.Command{
	Use:   "activate <id>",
	Short: "Activate a previously deactivated agent",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("POST", "/agents/registry/"+args[0]+"/activate", nil, agentCols)
	},
}

var agentDeactivateCmd = &cobra.Command{
	Use:   "deactivate <id>",
	Short: "Deactivate an agent (and its children) without deleting it",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("POST", "/agents/registry/"+args[0]+"/deactivate", nil, agentCols)
	},
}

var agentRotateKeyCmd = &cobra.Command{
	Use:   "rotate-key <id>",
	Short: "Rotate an agent's API key (revokes old, prints the new key once)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out, err := send("POST", "/agents/registry/"+args[0]+"/rotate-key", nil)
		if err != nil {
			return err
		}
		return printResult(out, []map[string]any{agentRegisterRow(out)}, registerCols)
	},
}

var agentDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Deactivate an agent (soft delete) and revoke its keys",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("DELETE", "/agents/registry/"+args[0], nil, agentCols)
	},
}

func init() {
	agentBodyFlags(agentRegisterCmd)
	agentBodyFlags(agentUpdateCmd)
	agentRegisterCmd.MarkFlagRequired("name")
	agentRegisterCmd.MarkFlagRequired("external-id")
	agentRegisterCmd.MarkFlagRequired("created-by")
	agentUpdateCmd.Flags().String("status", "", "identity status override")
	identityListFlags(agentListCmd)
	agentCmd.AddCommand(
		agentRegisterCmd, agentGetCmd, agentListCmd, agentFacetsCmd, agentUpdateCmd,
		agentActivateCmd, agentDeactivateCmd, agentRotateKeyCmd, agentDeleteCmd,
	)
	rootCmd.AddCommand(agentCmd)
}
