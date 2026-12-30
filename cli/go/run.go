package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
)

func errUsage(msg string) error { return errors.New(msg) }

// fetch issues GET and decodes the body.
func fetch(path string, q url.Values) (any, error) {
	c, err := api()
	if err != nil {
		return nil, err
	}
	var body any
	if err := c.get(path, q, &body); err != nil {
		return nil, err
	}
	return body, nil
}

// fetchNoTenant issues GET without tenant headers.
func fetchNoTenant(path string, q url.Values) (any, error) {
	c, err := apiNoTenant()
	if err != nil {
		return nil, err
	}
	var body any
	if err := c.get(path, q, &body); err != nil {
		return nil, err
	}
	return body, nil
}

// send issues a write request and decodes the body.
func send(method, path string, body any) (any, error) {
	c, err := api()
	if err != nil {
		return nil, err
	}
	var out any
	if err := c.do(method, path, nil, body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// listPath does GET + list-style output for path.
func listPath(path, itemsKey string, q url.Values, cols []column) error {
	body, err := fetch(path, q)
	if err != nil {
		return err
	}
	return printResult(body, items(body, itemsKey), cols)
}

// getPath does GET + single-object output for path.
func getPath(path string, cols []column) error {
	body, err := fetch(path, nil)
	if err != nil {
		return err
	}
	return printObject(body, cols)
}

// actPath issues a write and prints the response object.
func actPath(method, path string, body any, cols []column) error {
	out, err := send(method, path, body)
	if err != nil {
		return err
	}
	if out == nil {
		if jsonOutput() {
			return printJSON(map[string]any{"status": "ok"})
		}
		fmt.Fprintln(os.Stdout, method, path, "-> ok")
		return nil
	}
	return printObject(out, cols)
}

// kvTable prints a vertical FIELD/VALUE table for one response object.
// get commands use it instead of a wrapped single-row table.
func kvTable(row map[string]any, cols []column) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, c := range cols {
		value := strings.ReplaceAll(c.get(row), "\n", " ")
		fmt.Fprintf(w, "%s\t%s\n", c.name, value)
	}
	return w.Flush()
}
