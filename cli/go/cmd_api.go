package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/spf13/cobra"
)

var apiCmd = &cobra.Command{
	Use:   "api <METHOD> <path>",
	Short: "Call any admin API endpoint directly (covers resources without a dedicated command)",
	Long: `Examples:
  zeroidctl api GET /tenant-settings
  zeroidctl api PUT /tenant-settings -d @settings.json
  zeroidctl api GET /signals -q limit=10 -q mission_id=m-123
  zeroidctl api POST /attestation-policies -d '{"proof_type":"k8s","config":{}}'`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		method := strings.ToUpper(args[0])
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		default:
			return fmt.Errorf("unsupported method %q", method)
		}
		var body any
		if dataString(cmd) != "" {
			parsed, err := baseBody(cmd)
			if err != nil {
				return err
			}
			body = parsed
		}
		q := url.Values{}
		for _, pair := range mustStrings(cmd, "query") {
			key, value, ok := strings.Cut(pair, "=")
			if !ok {
				return fmt.Errorf("-q expects key=value, got %q", pair)
			}
			q.Add(key, value)
		}
		c, err := api()
		if err != nil {
			return err
		}
		var out any
		if err := c.do(method, args[1], q, body, &out); err != nil {
			return err
		}
		if out == nil {
			fmt.Fprintln(cmd.OutOrStdout(), method, args[1], "-> ok")
			return nil
		}
		return printJSON(out)
	},
}

func mustStrings(cmd *cobra.Command, name string) []string {
	values, _ := cmd.Flags().GetStringArray(name)
	return values
}

func init() {
	apiCmd.Flags().StringArrayP("query", "q", nil, "query parameter key=value (repeatable)")
	dataFlag(apiCmd)
	rootCmd.AddCommand(apiCmd)
}
