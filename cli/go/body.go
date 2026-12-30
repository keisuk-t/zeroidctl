package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// dataFlag registers the shared -d/--data flag for request bodies: inline
// JSON or @file. Returns nothing; read with dataString.
func dataFlag(cmd *cobra.Command) {
	cmd.Flags().StringP("data", "d", "", "request body: inline JSON or @file (explicit flags override its top-level keys)")
}

func dataString(cmd *cobra.Command) string {
	value, _ := cmd.Flags().GetString("data")
	return value
}

// decodeJSON preserves numeric literals and accepts exactly one JSON value.
func decodeJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if dec.Decode(new(json.RawMessage)) != io.EOF {
		return fmt.Errorf("unexpected data after JSON value")
	}
	return nil
}

func requireStrings(body map[string]any, keys ...string) error {
	for _, key := range keys {
		value, _ := body[key].(string)
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("--%s or JSON field %q must be a non-empty string", strings.ReplaceAll(key, "_", "-"), key)
		}
	}
	return nil
}

// baseBody parses -d into a map. "@path" reads a file; otherwise the value is
// inline JSON. No -d yields an empty map.
func baseBody(cmd *cobra.Command) (map[string]any, error) {
	value := dataString(cmd)
	if value == "" {
		return map[string]any{}, nil
	}
	var data []byte
	if strings.HasPrefix(value, "@") {
		var err error
		if data, err = os.ReadFile(strings.TrimPrefix(value, "@")); err != nil {
			return nil, err
		}
	} else {
		data = []byte(value)
	}
	body := map[string]any{}
	if err := decodeJSON(data, &body); err != nil {
		return nil, fmt.Errorf("--data must be a JSON object: %w", err)
	}
	if body == nil {
		return nil, fmt.Errorf("--data must be a JSON object, got null")
	}
	return body, nil
}

// changed reports whether a flag was set explicitly — the only values a PATCH
// sends, and the keys that override a -d base body.
func changed(cmd *cobra.Command, name string) bool {
	return cmd.Flags().Changed(name)
}

func putString(body map[string]any, cmd *cobra.Command, flag, key string) {
	if changed(cmd, flag) {
		value, _ := cmd.Flags().GetString(flag)
		body[key] = value
	}
}

func putStrings(body map[string]any, cmd *cobra.Command, flag, key string) {
	if changed(cmd, flag) {
		value, _ := cmd.Flags().GetStringSlice(flag)
		body[key] = value
	}
}

func putInt(body map[string]any, cmd *cobra.Command, flag, key string) {
	if changed(cmd, flag) {
		value, _ := cmd.Flags().GetInt(flag)
		body[key] = value
	}
}

func putBool(body map[string]any, cmd *cobra.Command, flag, key string) {
	if changed(cmd, flag) {
		value, _ := cmd.Flags().GetBool(flag)
		body[key] = value
	}
}

// putJSON stores a flag that carries raw JSON (objects or arrays such as
// claim_mapping, labels, capabilities) as its decoded value.
func putJSON(body map[string]any, cmd *cobra.Command, flag, key string) error {
	if !changed(cmd, flag) {
		return nil
	}
	value, _ := cmd.Flags().GetString(flag)
	var decoded any
	if err := decodeJSON([]byte(value), &decoded); err != nil {
		return fmt.Errorf("--%s must be valid JSON: %w", flag, err)
	}
	body[key] = decoded
	return nil
}

// putFile reads a file (e.g. a PEM public key) into a string field.
func putFile(body map[string]any, cmd *cobra.Command, flag, key string) error {
	if !changed(cmd, flag) {
		return nil
	}
	path, _ := cmd.Flags().GetString(flag)
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	body[key] = string(data)
	return nil
}

// query builds url.Values from list-command flags; only set flags are sent.
// pairs alternates flag name and query parameter name.
func query(cmd *cobra.Command, pairs ...string) url.Values {
	values := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if changed(cmd, pairs[i]) {
			value, _ := cmd.Flags().GetString(pairs[i])
			values.Set(pairs[i+1], value)
		}
	}
	return values
}
