package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/spf13/cobra"
)

const cibaGrant = "urn:openid:params:grant-type:ciba"

func cibaCommand() *cobra.Command {
	cmd := grantCommand("ciba", cibaGrant, "client-id", "client-secret", "login-hint", "group-hint", "binding-message", "scope", "authorization-details")
	cmd.MarkFlagRequired("client-id")
	cmd.MarkFlagsOneRequired("login-hint", "group-hint")
	cmd.MarkFlagsMutuallyExclusive("login-hint", "group-hint")
	f := cmd.Flags()
	f.Lookup("authorization-details").Usage = "RFC 9396 JSON array of authorization details"
	f.Duration("interval", 5*time.Second, "polling interval (at least the server minimum)")
	f.Duration("timeout", 5*time.Minute, "overall CIBA timeout")
	f.Bool("no-wait", false, "print auth_req_id without polling")
	return cmd
}

func runCIBA(cmd *cobra.Command, c *tokenClient, form url.Values) error {
	f := cmd.Flags()
	timeout, _ := f.GetDuration("timeout")
	interval, _ := f.GetDuration("interval")
	if timeout <= 0 || interval <= 0 {
		return errUsage("--timeout and --interval must be positive durations")
	}
	if details := form.Get("authorization_details"); details != "" {
		var entries []map[string]any
		if json.Unmarshal([]byte(details), &entries) != nil || entries == nil {
			return errUsage("--authorization-details must be a JSON array of objects")
		}
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
	defer cancel()
	response, err := c.post(ctx, "/oauth2/bc-authorize", form)
	if err != nil {
		return err
	}
	id, _ := response["auth_req_id"].(string)
	if id == "" {
		return errUsage("missing auth_req_id in backchannel response")
	}
	if noWait, _ := f.GetBool("no-wait"); noWait {
		raw, _ := f.GetBool("json")
		if raw || jsonOutput() {
			return printJSON(response)
		}
		fmt.Println(id)
		return nil
	}
	if expires := cibaDuration(response, "expires_in"); expires > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, expires)
		defer stop()
	}
	minimum := cibaDuration(response, "interval")
	if minimum <= 0 {
		minimum = 5 * time.Second
	}
	interval = max(interval, minimum)
	poll := query(cmd, "client-id", "client_id", "client-secret", "client_secret")
	poll.Set("grant_type", cibaGrant)
	poll.Set("auth_req_id", id)
	addTokenOptions(cmd, poll)
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("CIBA polling: %w", ctx.Err())
		case <-time.After(interval):
		}
		out, err := c.post(ctx, tokenPath, poll)
		if err == nil {
			return printIssuedToken(cmd, out)
		}
		failure, ok := err.(*oauthError)
		if !ok || failure.status != http.StatusBadRequest {
			return err
		}
		switch failure.Code {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5 * time.Second
		default:
			return err
		}
	}
}

func cibaDuration(response map[string]any, key string) time.Duration {
	seconds, _ := response[key].(json.Number)
	value, _ := time.ParseDuration(seconds.String() + "s")
	return value
}
