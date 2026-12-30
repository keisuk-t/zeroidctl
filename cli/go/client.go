package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// validEndpoint mirrors rca/go: HTTPS only, HTTP allowed on loopback IPs.
func validEndpoint(address string) bool {
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" ||
		!(endpoint.Scheme == "https" || (endpoint.Scheme == "http" && slices.Contains([]string{"127.0.0.1", "::1", "localhost"}, endpoint.Hostname()))) {
		return false
	}
	return true
}

type requestClient struct {
	settings *settings
	http     *http.Client
	noTenant bool
}

// do issues one admin API request and decodes a JSON body into out (any
// pointer, or nil to discard). It returns the raw body too for callers that
// shape output themselves.
func (c *requestClient) do(method, path string, query url.Values, body any, out any) error {
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("path must start with /: %q", path)
	}
	address := c.settings.server + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, address, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if !c.noTenant {
		if c.settings.account != "" {
			req.Header.Set("X-Account-ID", c.settings.account)
		}
		if c.settings.project != "" {
			req.Header.Set("X-Project-ID", c.settings.project)
		}
		if c.settings.user != "" {
			req.Header.Set("X-User-ID", c.settings.user)
		}
	}
	for _, header := range c.settings.headers {
		name, value, ok := strings.Cut(header, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return fmt.Errorf("invalid header %q: expected 'Name: value'", header)
		}
		req.Header.Set(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Never echo raw error bodies: they can carry credential material.
		return apiError(resp.StatusCode, data)
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("decoding %s %s response: %w", method, path, err)
	}
	return nil
}

// apiError surfaces only the structured fields of a huma problem document —
// status, title, code and a bounded detail — never the raw body.
func apiError(status int, data []byte) error {
	var problem struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
		Code   string `json:"code"`
	}
	_ = json.Unmarshal(data, &problem)
	msg := fmt.Sprintf("HTTP %d", status)
	if problem.Title != "" {
		msg += ": " + problem.Title
	}
	if problem.Code != "" {
		msg += " [" + problem.Code + "]"
	}
	if problem.Detail != "" {
		detail := problem.Detail
		if len(detail) > 500 {
			detail = detail[:500] + "…"
		}
		msg += " — " + detail
	}
	return fmt.Errorf("%s", msg)
}

// get decodes a GET response into out.
func (c *requestClient) get(path string, query url.Values, out any) error {
	return c.do(http.MethodGet, path, query, nil, out)
}

// mapOf re-decodes a decoded response body into map form for table rendering.
func mapOf(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// items extracts the array under key from a decoded list response.
func items(v any, key string) []map[string]any {
	m := mapOf(v)
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]map[string]any, 0, len(raw))
	for _, element := range raw {
		if item, ok := element.(map[string]any); ok {
			out = append(out, item)
		}
	}
	return out
}
