package main

import (
	"github.com/spf13/cobra"
)

var credentialCols = []column{
	col("ID", "id"),
	col("IDENTITY ID", "identity_id"),
	col("JTI", "jti"),
	col("SUBJECT", "subject"),
	col("MISSION", "mission_id"),
	colFn("SCOPES", func(m map[string]any) string { return joinList(m, "scopes") }),
	col("GRANT", "grant_type"),
	col("REVOKED", "is_revoked"),
	colFn("ISSUED", func(m map[string]any) string { return ts(m, "issued_at") }),
	colFn("EXPIRES", func(m map[string]any) string { return ts(m, "expires_at") }),
}

var credentialCmd = &cobra.Command{
	Use:     "credential",
	Aliases: []string{"credentials"},
	Short:   "Inspect issued credentials and revoke or rotate them",
}

var credentialListCmd = &cobra.Command{
	Use:   "list",
	Short: "List credentials (optionally for one identity or mission)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/credentials", "credentials", query(cmd,
			"identity-id", "identity_id",
			"mission-id", "mission_id",
		), credentialCols)
	},
}

var credentialGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get a credential record by ID",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return getPath("/credentials/"+args[0], credentialCols)
	},
}

var credentialRevokeCmd = &cobra.Command{
	Use:   "revoke <id>",
	Short: "Revoke a credential",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]any{}
		putString(body, cmd, "reason", "reason")
		return actPath("POST", "/credentials/"+args[0]+"/revoke", body, nil)
	},
}

var credentialRotateCmd = &cobra.Command{
	Use:   "rotate <id>",
	Short: "Rotate a credential (revoke old + issue new)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		out, err := send("POST", "/credentials/"+args[0]+"/rotate", nil)
		if err != nil {
			return err
		}
		if row := mapOf(out); row != nil {
			if cred, ok := row["credential"].(map[string]any); ok {
				return printResult(out, []map[string]any{cred}, credentialCols)
			}
		}
		return printJSON(out)
	},
}

func init() {
	credentialListCmd.Flags().String("identity-id", "", "filter by identity UUID")
	credentialListCmd.Flags().String("mission-id", "", "filter by delegation-tree mission_id")
	credentialRevokeCmd.Flags().String("reason", "", "revocation reason")
	credentialCmd.AddCommand(credentialListCmd, credentialGetCmd, credentialRevokeCmd, credentialRotateCmd)
	rootCmd.AddCommand(credentialCmd)
}
