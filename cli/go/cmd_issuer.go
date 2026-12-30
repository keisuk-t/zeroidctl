package main

import (
	"github.com/spf13/cobra"
)

var issuerCols = []column{
	col("ID", "id"),
	col("ISSUER", "issuer"),
	col("KIND", "kind"),
	col("NAME", "display_name"),
	col("ENABLED", "enabled"),
	colFn("AUDIENCES", func(m map[string]any) string { return joinList(m, "audiences") }),
	colFn("ALGS", func(m map[string]any) string { return joinList(m, "algorithms") }),
	col("JWKS URI", "jwks_uri"),
	col("FIRST CONTACT", "first_contact"),
	colFn("CREATED", func(m map[string]any) string { return ts(m, "created_at") }),
}

var bindingCols = []column{
	col("ID", "id"),
	col("SUBJECT KEY", "subject_key"),
	col("IDENTITY ID", "identity_id"),
	col("ENABLED", "enabled"),
	col("DISABLED EXPLICITLY", "explicitly_disabled"),
	colFn("CREATED", func(m map[string]any) string { return ts(m, "created_at") }),
}

func issuerBodyFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.String("issuer", "", "issuer URL — the iss value tokens carry, matched exactly")
	f.String("kind", "", "issuer kind: person|workload|aauth_agent_provider")
	f.String("display-name", "", "display name")
	f.String("preset", "", "fill IdP-fixed fields: entra|okta|gcp|generic")
	f.StringSlice("audiences", nil, "extra accepted aud values (required on workload rows)")
	f.StringSlice("algorithms", nil, "subset of RS256, ES256, ES384, PS256 (default all)")
	f.String("claim-mapping", "", "claim mapping as a JSON object (zeroid name -> token claim)")
	f.String("claim-constraints", "", "claim constraints as a JSON object (claim -> accepted values)")
	f.StringSlice("propagate-claims", nil, "subset of auth_time, acr, amr")
	f.Int("max-token-age", 0, "maximum accepted token age in seconds (1-3600, default 600)")
	f.Int("jwks-cache-ttl", 0, "JWKS cache TTL in seconds (30-86400, default 300)")
	f.String("accepted-audience", "", "workload rows: one further exact aud value to accept")
	f.Bool("trust-email", false, "person rows: trust the issuer's own email claim")
	f.String("first-contact", "", "unbound credential handling: off|discover|adopt")
	f.String("first-contact-project", "", "project first contact registers agents into")
	f.String("first-contact-owner", "", "owner user ID for adopted agents")
	f.String("first-contact-policy", "", "credential policy ID for adopted agents")
	dataFlag(cmd)
}

func issuerBody(cmd *cobra.Command) (map[string]any, error) {
	body, err := baseBody(cmd)
	if err != nil {
		return nil, err
	}
	putString(body, cmd, "issuer", "issuer")
	putString(body, cmd, "kind", "kind")
	putString(body, cmd, "display-name", "display_name")
	putString(body, cmd, "preset", "preset")
	putStrings(body, cmd, "audiences", "audiences")
	putStrings(body, cmd, "algorithms", "algorithms")
	putStrings(body, cmd, "propagate-claims", "propagate_claims")
	putInt(body, cmd, "max-token-age", "max_token_age_seconds")
	putInt(body, cmd, "jwks-cache-ttl", "jwks_cache_ttl_seconds")
	putString(body, cmd, "accepted-audience", "accepted_audience")
	putBool(body, cmd, "trust-email", "trust_email")
	putString(body, cmd, "first-contact", "first_contact")
	putString(body, cmd, "first-contact-project", "first_contact_project_id")
	putString(body, cmd, "first-contact-owner", "first_contact_owner_user_id")
	putString(body, cmd, "first-contact-policy", "first_contact_credential_policy_id")
	for _, pair := range [][2]string{{"claim-mapping", "claim_mapping"}, {"claim-constraints", "claim_constraints"}} {
		if err := putJSON(body, cmd, pair[0], pair[1]); err != nil {
			return nil, err
		}
	}
	return body, nil
}

var issuerCmd = &cobra.Command{
	Use:     "issuer",
	Aliases: []string{"issuers", "external-issuer"},
	Short:   "Manage trusted external issuers and their credential bindings",
}

var issuerCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Trust an issuer for the account (kind person or workload)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body, err := issuerBody(cmd)
		if err != nil {
			return err
		}
		if err := requireStrings(body, "issuer", "kind"); err != nil {
			return err
		}
		if changed(cmd, "disabled") {
			disabled, _ := cmd.Flags().GetBool("disabled")
			body["enabled"] = !disabled
		}
		return actPath("POST", "/external-issuers", body, issuerCols)
	},
}

var issuerUpdateCmd = &cobra.Command{
	Use:   "update <id>",
	Short: "Update a trusted issuer (only provided fields are sent)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := issuerBody(cmd)
		if err != nil {
			return err
		}
		if changed(cmd, "enabled") {
			enabled, _ := cmd.Flags().GetBool("enabled")
			body["enabled"] = enabled
		}
		putString(body, cmd, "if-updated-at", "if_updated_at")
		return actPath("PATCH", "/external-issuers/"+args[0], body, issuerCols)
	},
}

var issuerDeleteCmd = &cobra.Command{
	Use:   "delete <id>",
	Short: "Stop trusting an issuer",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("DELETE", "/external-issuers/"+args[0], nil, nil)
	},
}

var issuerRefreshCmd = &cobra.Command{
	Use:   "refresh <id>",
	Short: "Re-read the issuer's discovery document and keys",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("POST", "/external-issuers/"+args[0]+"/refresh", nil, issuerCols)
	},
}

var issuerCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Probe an issuer's discovery document and JWKS before trusting it",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body := map[string]any{}
		putString(body, cmd, "issuer", "issuer")
		putString(body, cmd, "kind", "kind")
		if _, ok := body["issuer"]; !ok {
			return errUsage("--issuer is required")
		}
		out, err := send("POST", "/external-issuers/check", body)
		if err != nil {
			return err
		}
		return printObject(out, []column{
			col("JWKS URI", "jwks_uri"),
			col("REACHABLE", "reachable"),
			col("KEYS", "key_count"),
			colFn("KIDS", func(m map[string]any) string { return joinList(m, "kids") }),
			col("ERROR", "error"),
		})
	},
}

var issuerDiscoveryCmd = &cobra.Command{
	Use:   "discovery <id>",
	Short: "Read a person issuer's sign-in endpoints from its discovery document",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body, err := fetch("/external-issuers/"+args[0]+"/discovery", nil)
		if err != nil {
			return err
		}
		return printJSON(body)
	},
}

var issuerVerifyIDTokenCmd = &cobra.Command{
	Use:   "verify-id-token <id>",
	Short: "Verify an ID token under a person issuer, as the ID-token exchange would",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]any{}
		putString(body, cmd, "id-token", "id_token")
		putString(body, cmd, "client-id", "client_id")
		putString(body, cmd, "nonce", "nonce")
		for _, key := range []string{"id_token", "client_id"} {
			if _, ok := body[key]; !ok {
				return errUsage("--id-token and --client-id are required")
			}
		}
		out, err := send("POST", "/external-issuers/"+args[0]+"/verify-id-token", body)
		if err != nil {
			return err
		}
		return printJSON(out)
	},
}

var issuerVerifyWorkloadTokenCmd = &cobra.Command{
	Use:   "verify-workload-token <id>",
	Short: "Verify a token under a workload issuer (ownership challenge or platform token)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]any{}
		putString(body, cmd, "token", "token")
		putString(body, cmd, "audience", "audience")
		putString(body, cmd, "mode", "mode")
		if _, ok := body["token"]; !ok {
			return errUsage("--token is required")
		}
		out, err := send("POST", "/external-issuers/"+args[0]+"/verify-workload-token", body)
		if err != nil {
			return err
		}
		return printJSON(out)
	},
}

var issuerListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the account's trusted issuers",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/external-issuers", "items", nil, issuerCols)
	},
}

var issuerGetCmd = &cobra.Command{
	Use:   "get <id>",
	Short: "Get a trusted issuer",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return getPath("/external-issuers/"+args[0], issuerCols)
	},
}

var bindingCmd = &cobra.Command{
	Use:     "binding",
	Aliases: []string{"bindings"},
	Short:   "Manage credential bindings under a trusted issuer",
}

func issuerIDFlag(cmd *cobra.Command) string {
	id, _ := cmd.Flags().GetString("issuer-id")
	return id
}

var bindingCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Bind a credential subject (e.g. system:serviceaccount:ns:name) to an identity",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		body := map[string]any{}
		putString(body, cmd, "subject-key", "subject_key")
		putString(body, cmd, "identity-id", "identity_id")
		for _, key := range []string{"subject_key", "identity_id"} {
			if _, ok := body[key]; !ok {
				return errUsage("--subject-key and --identity-id are required")
			}
		}
		if changed(cmd, "disabled") {
			disabled, _ := cmd.Flags().GetBool("disabled")
			body["enabled"] = !disabled
		}
		withClient, _ := cmd.Flags().GetBool("with-client")
		if withClient || (!changed(cmd, "with-client") && changed(cmd, "client-id")) {
			clientID, _ := cmd.Flags().GetString("client-id")
			if clientID == "" {
				clientID = body["subject_key"].(string)
			}
			body["oauth_client"] = map[string]any{"client_id": clientID}
		}
		return actPath("POST", "/external-issuers/"+issuerIDFlag(cmd)+"/bindings", body, bindingCols)
	},
}

var bindingUpdateCmd = &cobra.Command{
	Use:   "update <binding-id>",
	Short: "Enable or disable a credential binding",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		body := map[string]any{}
		if changed(cmd, "enabled") {
			enabled, _ := cmd.Flags().GetBool("enabled")
			body["enabled"] = enabled
		}
		if len(body) == 0 {
			return errUsage("nothing to update: pass --enabled or --enabled=false")
		}
		return actPath("PATCH", "/external-issuers/"+issuerIDFlag(cmd)+"/bindings/"+args[0], body, bindingCols)
	},
}

var bindingDeleteCmd = &cobra.Command{
	Use:   "delete <binding-id>",
	Short: "Delete a credential binding",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return actPath("DELETE", "/external-issuers/"+issuerIDFlag(cmd)+"/bindings/"+args[0], nil, nil)
	},
}

var bindingListCmd = &cobra.Command{
	Use:   "list",
	Short: "List an issuer's credential bindings",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/external-issuers/"+issuerIDFlag(cmd)+"/bindings", "items", nil, bindingCols)
	},
}

var bindingGetCmd = &cobra.Command{
	Use:   "get <binding-id>",
	Short: "Get a credential binding",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return getPath("/external-issuers/"+issuerIDFlag(cmd)+"/bindings/"+args[0], bindingCols)
	},
}

var bindingListAllCmd = &cobra.Command{
	Use:   "list-all",
	Short: "List the account's credential bindings across all issuers",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return listPath("/external-issuers/bindings", "items", nil, bindingCols)
	},
}

func issuerIDFlagSet(cmd *cobra.Command) {
	cmd.Flags().String("issuer-id", "", "issuer row ID (required)")
	cmd.MarkFlagRequired("issuer-id")
}

func init() {
	issuerBodyFlags(issuerCreateCmd)
	issuerBodyFlags(issuerUpdateCmd)
	issuerCreateCmd.Flags().Bool("disabled", false, "create the row disabled (enable later once ownership is proven)")
	issuerUpdateCmd.Flags().Bool("enabled", false, "enable the row (use --enabled=false to disable)")
	issuerUpdateCmd.Flags().String("if-updated-at", "", "apply only if updated_at still equals this RFC3339 value")
	issuerCheckCmd.Flags().String("issuer", "", "issuer URL to probe (required)")
	issuerCheckCmd.Flags().String("kind", "", "person|workload|aauth_agent_provider (default person)")
	issuerVerifyIDTokenCmd.Flags().String("id-token", "", "ID token from the person's sign-in")
	issuerVerifyIDTokenCmd.Flags().String("client-id", "", "the app the token was issued to (in aud)")
	issuerVerifyIDTokenCmd.Flags().String("nonce", "", "the nonce sent on the authorization request")
	issuerVerifyWorkloadTokenCmd.Flags().String("token", "", "token from the workload issuer")
	issuerVerifyWorkloadTokenCmd.Flags().String("audience", "", "challenge mode: the one-time audience")
	issuerVerifyWorkloadTokenCmd.Flags().String("mode", "", "challenge|platform_token (default challenge)")
	for _, c := range []*cobra.Command{bindingCreateCmd, bindingUpdateCmd, bindingDeleteCmd, bindingListCmd, bindingGetCmd} {
		issuerIDFlagSet(c)
	}
	bindingCreateCmd.Flags().String("subject-key", "", "credential subject (ID-JAG act.sub, client_id, or assertion sub)")
	bindingCreateCmd.Flags().String("identity-id", "", "identity ID to bind (required)")
	bindingCreateCmd.Flags().Bool("disabled", false, "create the binding disabled")
	bindingCreateCmd.Flags().Bool("with-client", false, "also create the linked private_key_jwt OAuth client")
	bindingCreateCmd.Flags().String("client-id", "", "client_id for --with-client (default: the subject key)")
	bindingUpdateCmd.Flags().Bool("enabled", false, "enable the binding (use --enabled=false to disable)")
	issuerCmd.AddCommand(
		issuerCreateCmd, issuerUpdateCmd, issuerDeleteCmd, issuerRefreshCmd,
		issuerListCmd, issuerGetCmd, issuerCheckCmd, issuerDiscoveryCmd,
		issuerVerifyIDTokenCmd, issuerVerifyWorkloadTokenCmd,
	)
	bindingCmd.AddCommand(bindingCreateCmd, bindingUpdateCmd, bindingDeleteCmd, bindingListCmd, bindingGetCmd, bindingListAllCmd)
	rootCmd.AddCommand(issuerCmd, bindingCmd)
}
