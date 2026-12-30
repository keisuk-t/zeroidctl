package main

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage connection profiles (~/.config/zeroidctl/config.json)",
}

var configSetCmd = &cobra.Command{
	Use:   "set <name>",
	Short: "Create or update a profile (changing server clears stored headers)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := readConfig()
		if err != nil {
			return err
		}
		if cfg.Profiles == nil {
			cfg.Profiles = map[string]profile{}
		}
		p := cfg.Profiles[args[0]]
		if changed(cmd, "server") {
			server := flagValue(cmd, "server")
			endpoint := strings.TrimRight(server, "/")
			if server != "" && !validEndpoint(endpoint) {
				return fmt.Errorf("invalid --server: expected HTTPS (HTTP allowed on loopback)")
			}
			if endpoint != strings.TrimRight(p.Server, "/") {
				p.Headers = nil
			}
			p.Server = server
		}
		if changed(cmd, "account") {
			p.AccountID = flagValue(cmd, "account")
		}
		if changed(cmd, "project") {
			p.ProjectID = flagValue(cmd, "project")
		}
		if changed(cmd, "user") {
			p.UserID = flagValue(cmd, "user")
		}
		for _, header := range mustStrings(cmd, "header") {
			name, value, ok := strings.Cut(header, ":")
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if !ok || name == "" {
				return fmt.Errorf("--header expects 'Name: value'")
			}
			if p.Headers == nil {
				p.Headers = map[string]string{}
			}
			for old := range p.Headers {
				if strings.EqualFold(strings.TrimSpace(old), name) {
					delete(p.Headers, old)
				}
			}
			p.Headers[name] = strings.TrimSpace(value)
		}
		cfg.Profiles[args[0]] = p
		if cfg.ActiveProfile == "" {
			cfg.ActiveProfile = args[0]
		}
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "profile %q saved", args[0])
		if cfg.ActiveProfile == args[0] {
			fmt.Fprint(cmd.OutOrStdout(), " (active)")
		}
		fmt.Fprintln(cmd.OutOrStdout())
		return nil
	},
}

var configUseCmd = &cobra.Command{
	Use:   "use <name>",
	Short: "Set the active profile",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := readConfig()
		if err != nil {
			return err
		}
		if _, ok := cfg.Profiles[args[0]]; !ok {
			return fmt.Errorf("profile %q not found", args[0])
		}
		cfg.ActiveProfile = args[0]
		if err := writeConfig(cfg); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "active profile: %s\n", args[0])
		return nil
	},
}

var configListCmd = &cobra.Command{
	Use:   "list",
	Short: "List profiles",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := readConfig()
		if err != nil {
			return err
		}
		names := make([]string, 0, len(cfg.Profiles))
		for name := range cfg.Profiles {
			names = append(names, name)
		}
		sort.Strings(names)
		rows := []map[string]any{}
		for _, name := range names {
			p := cfg.Profiles[name]
			rows = append(rows, map[string]any{
				"profile": name, "active": name == cfg.ActiveProfile,
				"server": p.Server, "account": p.AccountID, "project": p.ProjectID, "user": p.UserID,
			})
		}
		return printTable(rows, []column{
			col("PROFILE", "profile"), col("ACTIVE", "active"), col("SERVER", "server"),
			col("ACCOUNT", "account"), col("PROJECT", "project"), col("USER", "user"),
		})
	},
}

var configShowCmd = &cobra.Command{
	Use:   "show [name]",
	Short: "Show one profile (default: the active profile)",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := readConfig()
		if err != nil {
			return err
		}
		name := cfg.ActiveProfile
		if len(args) == 1 {
			name = args[0]
		}
		p, ok := cfg.Profiles[name]
		if !ok {
			return fmt.Errorf("profile %q not found", name)
		}
		return printJSON(map[string]any{"name": name, "profile": p})
	},
}

var configDeleteCmd = &cobra.Command{
	Use:   "delete <name>",
	Short: "Delete a profile",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := readConfig()
		if err != nil {
			return err
		}
		if _, ok := cfg.Profiles[args[0]]; !ok {
			return fmt.Errorf("profile %q not found", args[0])
		}
		delete(cfg.Profiles, args[0])
		if cfg.ActiveProfile == args[0] {
			cfg.ActiveProfile = ""
		}
		return writeConfig(cfg)
	},
}

func init() {
	f := configSetCmd.Flags()
	f.String("server", "", "ZeroID base URL (use --server= to clear)")
	f.String("account", "", "account ID")
	f.String("project", "", "project ID")
	f.String("user", "", "default caller user ID")
	f.StringArray("header", nil, "stored request header 'Name: value' (repeatable; for deployer admin auth)")
	configCmd.AddCommand(configSetCmd, configUseCmd, configListCmd, configShowCmd, configDeleteCmd)
	rootCmd.AddCommand(configCmd)
}
