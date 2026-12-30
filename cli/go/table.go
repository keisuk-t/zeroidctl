package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

// column renders one table column from a decoded response object.
type column struct {
	name string
	get  func(map[string]any) string
}

func col(name, key string) column {
	return column{name: name, get: func(m map[string]any) string { return str(m, key) }}
}

func colFn(name string, get func(map[string]any) string) column {
	return column{name: name, get: get}
}

// flattenRow merges nested fields for display, preserving top-level values.
func flattenRow(out any, key string) map[string]any {
	full := mapOf(out)
	row := make(map[string]any)
	maps.Copy(row, mapOf(full[key]))
	maps.Copy(row, full)
	return row
}

// str reads a scalar field; objects/arrays render compact.
func str(m map[string]any, key string) string {
	switch value := m[key].(type) {
	case nil:
		return ""
	case string:
		return value
	case bool:
		if value {
			return "true"
		}
		return "false"
	case float64:
		return fmt.Sprintf("%v", value)
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return ""
		}
		return string(data)
	}
}

// joinList renders a string-array field comma-separated.
func joinList(m map[string]any, key string) string {
	raw, ok := m[key].([]any)
	if !ok {
		return str(m, key)
	}
	parts := make([]string, 0, len(raw))
	for _, element := range raw {
		parts = append(parts, fmt.Sprintf("%v", element))
	}
	return strings.Join(parts, ",")
}

// ts renders an RFC3339 timestamp field as a short UTC time.
func ts(m map[string]any, key string) string {
	value, _ := m[key].(string)
	if value == "" {
		return ""
	}
	if parsed, err := time.Parse(time.RFC3339, value); err == nil {
		return parsed.UTC().Format("2006-01-02 15:04:05")
	}
	return value
}

func jsonOutput() bool { return flags.output == "json" }

// printJSON writes the decoded response as indented JSON.
func printJSON(v any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(v)
}

// printTable writes rows under a header line via tabwriter.
func printTable(rows []map[string]any, cols []column) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = c.name
	}
	fmt.Fprintln(w, strings.Join(names, "\t"))
	for _, row := range rows {
		values := make([]string, len(cols))
		for i, c := range cols {
			values[i] = c.get(row)
		}
		fmt.Fprintln(w, strings.Join(values, "\t"))
	}
	return w.Flush()
}

// printResult renders a response: raw JSON under -o json, otherwise a table.
// rows is the row set (usually extracted with items()); single objects pass
// a one-element slice.
func printResult(full any, rows []map[string]any, cols []column) error {
	if jsonOutput() {
		return printJSON(full)
	}
	return printTable(rows, cols)
}

// printObject renders a single-object response as a vertical FIELD/VALUE
// table (or raw JSON under -o json or when no columns are defined).
func printObject(full any, cols []column) error {
	row := mapOf(full)
	if row == nil || len(cols) == 0 || jsonOutput() {
		return printJSON(full)
	}
	return kvTable(row, cols)
}
