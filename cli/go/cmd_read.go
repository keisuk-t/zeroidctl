package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

var delegationCmd = &cobra.Command{
	Use:     "delegation",
	Aliases: []string{"delegations"},
	Short:   "Inspect delegation chains (mission trees, scope attenuation)",
}

var delegationChainsCmd = &cobra.Command{
	Use:   "chains",
	Short: "List delegation chain summaries in a time window (default last 30 days)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/delegations/chains", "chains", query(cmd,
			"since", "since",
			"until", "until",
			"limit", "limit",
		), []column{
			col("CHAIN ID", "chain_id"),
			colFn("STARTED", func(m map[string]any) string { return ts(m, "started_at") }),
			colFn("LAST ACTIVITY", func(m map[string]any) string { return ts(m, "last_activity_at") }),
			col("CREDENTIALS", "credential_count"),
			col("MAX DEPTH", "max_depth"),
		})
	},
}

var delegationGraphCmd = &cobra.Command{
	Use:   "graph",
	Short: "Delegation subgraph centered on an identity (nodes + edges with scope attenuation)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := fetch("/delegations/graph", query(cmd,
			"identity-id", "identity_id",
			"depth", "depth",
		))
		if err != nil {
			return err
		}
		return printJSON(body)
	},
}

var delegationByJTICmd = &cobra.Command{
	Use:   "by-jti <jti>",
	Short: "Walk the parent_jti chain from a credential up to its root",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := fetch("/delegations/by-jti/"+args[0], nil)
		if err != nil {
			return err
		}
		return printResult(body, items(body, "chain"), []column{
			col("JTI", "jti"),
			col("PARENT JTI", "parent_jti"),
			col("FROM", "from"),
			col("TO", "to"),
			colFn("SCOPES IN", func(m map[string]any) string { return joinList(m, "scopes_in") }),
			colFn("SCOPES OUT", func(m map[string]any) string { return joinList(m, "scopes_out") }),
			colFn("ATTENUATED", func(m map[string]any) string { return joinList(m, "attenuated") }),
			col("DEPTH", "delegation_depth"),
			col("REVOKED", "is_revoked"),
			colFn("ISSUED", func(m map[string]any) string { return ts(m, "issued_at") }),
		})
	},
}

var auditCmd = &cobra.Command{
	Use:   "audit",
	Short: "List identity audit log entries for the tenant",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/identity-audit-logs", "audits", query(cmd,
			"identity-id", "identity_id",
			"table", "table_name",
			"action", "action",
			"user-id", "user_id",
		), []column{
			colFn("TIME", func(m map[string]any) string { return ts(m, "timestamp") }),
			col("TABLE", "table_name"),
			col("ACTION", "action"),
			col("STATUS", "status"),
			col("ENTITY", "entity_name"),
			col("USER", "user_id"),
			col("AUDIT ID", "audit_id"),
		})
	},
}

var expiringCmd = &cobra.Command{
	Use:   "expiring",
	Short: "List identities, policies, and API keys expiring within a window",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := fetch("/expiring-soon", query(cmd, "within", "within"))
		if err != nil {
			return err
		}
		if jsonOutput() {
			return printJSON(body)
		}
		for _, section := range []struct {
			title, key string
			cols       []column
		}{
			{"IDENTITIES", "identities", identityCols},
			{"CREDENTIAL POLICIES", "credential_policies", policyCols},
			{"API KEYS", "api_keys", apikeyCols},
		} {
			rows := items(body, section.key)
			if len(rows) == 0 {
				continue
			}
			fmt.Println(section.title)
			if err := printTable(rows, section.cols); err != nil {
				return err
			}
			fmt.Println()
		}
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check server health, readiness, and the signing JWKS",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		type probe struct {
			name, path string
			summarize  func(any) string
		}
		rows := []map[string]any{}
		failed := 0
		for _, p := range []probe{
			{"health", "/health", func(body any) string { return str(mapOf(body), "status") }},
			{"ready", "/ready", func(body any) string { return str(mapOf(body), "status") }},
			{"jwks", "/.well-known/jwks.json", func(body any) string {
				if keys, ok := mapOf(body)["keys"].([]any); ok {
					return fmt.Sprintf("%d keys", len(keys))
				}
				return ""
			}},
		} {
			row := map[string]any{"endpoint": p.path}
			body, err := fetchNoTenant(p.path, nil)
			if err != nil {
				failed++
				row["result"] = err.Error()
			} else {
				row["result"] = "ok " + p.summarize(body)
				row["body"] = body
			}
			rows = append(rows, row)
		}
		cols := []column{col("ENDPOINT", "endpoint"), col("RESULT", "result")}
		if err := printResult(rows, rows, cols); err != nil {
			return err
		}
		if failed > 0 {
			return fmt.Errorf("%d status checks failed", failed)
		}
		return nil
	},
}

// flagValue returns a flag value, tolerating absence so callers control errors.
func flagValue(cmd *cobra.Command, name string) string {
	value, _ := cmd.Flags().GetString(name)
	return value
}

func init() {
	delegationChainsCmd.Flags().String("since", "", "lower bound on issued_at (RFC3339)")
	delegationChainsCmd.Flags().String("until", "", "upper bound on issued_at (RFC3339)")
	delegationChainsCmd.Flags().String("limit", "", "maximum chains (default 50, max 500)")
	delegationGraphCmd.Flags().String("identity-id", "", "identity UUID to center the graph on")
	delegationGraphCmd.Flags().String("depth", "", "hops from the focal credential (deprecated upstream)")
	delegationGraphCmd.MarkFlagRequired("identity-id")
	auditCmd.Flags().String("identity-id", "", "filter by identity ID")
	auditCmd.Flags().String("table", "", "filter by source table (identities, credential_policies, ...)")
	auditCmd.Flags().String("action", "", "filter by action: CREATE|UPDATE|DELETE")
	auditCmd.Flags().String("user-id", "", "filter by user ID")
	expiringCmd.Flags().String("within", "", "lookahead window (e.g. 7d, 168h, 2w; default 7d)")
	delegationCmd.AddCommand(delegationChainsCmd, delegationGraphCmd, delegationByJTICmd)
	rootCmd.AddCommand(delegationCmd, auditCmd, expiringCmd, statusCmd)
}
