// zeroidctl admin CLI: configure and inspect the ZeroID management API.
package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// flags holds the persistent flag values; env/profile values are merged into
// it lazily by settings().
var flags struct {
	server, account, project, user, profile, output string
	headers                                         []string
	timeout                                         time.Duration
}

// settings is the resolved client context: flag > env > profile.
type settings struct {
	server, account, project, user string
	headers                        []string
}

var resolved *settings

func envOr(flag, env string) string {
	if flag != "" {
		return flag
	}
	return os.Getenv(env)
}

// settings resolves the effective context once. Every flag beats its
// environment variable, which beats the profile field.
func resolve() (*settings, error) {
	if resolved != nil {
		return resolved, nil
	}
	var p *profile
	if name, explicit := profileName(); name != "" {
		loaded, err := loadProfile(name)
		if err != nil {
			return nil, err
		}
		if loaded == nil && explicit {
			return nil, fmt.Errorf("profile %q not found in config file", name)
		}
		p = loaded
	}
	get := func(flag, env string, profileValue func() string) string {
		if v := envOr(flag, env); v != "" {
			return v
		}
		if p != nil {
			return profileValue()
		}
		return ""
	}
	s := &settings{
		server:  strings.TrimRight(get(flags.server, "ZEROID_SERVER", func() string { return p.Server }), "/"),
		account: get(flags.account, "ZEROID_ACCOUNT_ID", func() string { return p.AccountID }),
		project: get(flags.project, "ZEROID_PROJECT_ID", func() string { return p.ProjectID }),
		user:    get(flags.user, "ZEROID_USER_ID", func() string { return p.UserID }),
	}
	if p != nil && s.server != "" && s.server == strings.TrimRight(p.Server, "/") {
		seen := make(map[string]bool)
		for name, value := range p.Headers {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if seen[name] {
				return nil, fmt.Errorf("duplicate profile header %q: update it with config set --header", name)
			}
			seen[name] = true
			s.headers = append(s.headers, name+": "+value)
		}
	}
	s.headers = append(s.headers, flags.headers...)
	if s.server != "" && !validEndpoint(s.server) {
		return nil, fmt.Errorf("invalid --server %q: expected HTTPS (HTTP allowed on loopback)", s.server)
	}
	resolved = s
	return s, nil
}

// profileName picks --profile, then ZEROID_PROFILE, then the config file's
// active profile. The second return value reports whether the user named the
// profile explicitly, in which case a missing profile is an error.
func profileName() (string, bool) {
	if name := envOr(flags.profile, "ZEROID_PROFILE"); name != "" {
		return name, true
	}
	cfg, err := readConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		return "", false
	}
	return cfg.ActiveProfile, false
}

// httpClient is shared across commands in one invocation.
var httpClient *http.Client

// api builds a request client, requiring server and tenant context.
func api() (*requestClient, error) {
	s, err := resolve()
	if err != nil {
		return nil, err
	}
	var missing []string
	if s.server == "" {
		missing = append(missing, "--server (or ZEROID_SERVER, or a config profile)")
	}
	if s.account == "" {
		missing = append(missing, "--account (or ZEROID_ACCOUNT_ID)")
	}
	if s.project == "" {
		missing = append(missing, "--project (or ZEROID_PROJECT_ID)")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("this command needs %s", strings.Join(missing, ", "))
	}
	return &requestClient{settings: s, http: client()}, nil
}

// apiNoTenant builds a request client for server-level endpoints that carry
// no tenant headers (health, readiness, discovery).
func apiNoTenant() (*requestClient, error) {
	s, err := resolve()
	if err != nil {
		return nil, err
	}
	if s.server == "" {
		return nil, fmt.Errorf("this command needs --server (or ZEROID_SERVER, or a config profile)")
	}
	return &requestClient{settings: s, http: client(), noTenant: true}, nil
}

func client() *http.Client {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: flags.timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return httpClient
}

var rootCmd = &cobra.Command{
	Use:   "zeroidctl",
	Short: "Administer ZeroID: configure issuers, identities, policies; inspect delegations and state",
	Long: `zeroidctl wraps the ZeroID admin API. Tenant context comes from
--account/--project flags, ZEROID_* environment variables, or a named
profile (~/.config/zeroidctl/config.json, managed by "zeroidctl config").`,
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	f := rootCmd.PersistentFlags()
	f.StringVar(&flags.server, "server", "", "ZeroID base URL (env ZEROID_SERVER)")
	f.StringVar(&flags.account, "account", "", "account ID -> X-Account-ID (env ZEROID_ACCOUNT_ID)")
	f.StringVar(&flags.project, "project", "", "project ID -> X-Project-ID (env ZEROID_PROJECT_ID)")
	f.StringVar(&flags.user, "user", "", "caller user ID -> X-User-ID audit attribution (env ZEROID_USER_ID)")
	f.StringVar(&flags.profile, "profile", "", "config profile to use (env ZEROID_PROFILE)")
	f.StringArrayVarP(&flags.headers, "header", "H", nil, "extra request header 'Name: value' (repeatable, for deployer admin auth)")
	f.StringVarP(&flags.output, "output", "o", "table", "output format: table or json")
	f.DurationVar(&flags.timeout, "timeout", 15*time.Second, "HTTP request timeout")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
