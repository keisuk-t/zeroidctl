package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// profile is one named client context in the config file.
type profile struct {
	Server    string            `json:"server,omitempty"`
	AccountID string            `json:"account_id,omitempty"`
	ProjectID string            `json:"project_id,omitempty"`
	UserID    string            `json:"user_id,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
}

type configFile struct {
	ActiveProfile string             `json:"active_profile,omitempty"`
	Profiles      map[string]profile `json:"profiles,omitempty"`
}

// configPath resolves ~/.config/zeroidctl/config.json, overridable with
// ZEROIDCTL_CONFIG for tests and side-by-side installs.
func configPath() (string, error) {
	if path := os.Getenv("ZEROIDCTL_CONFIG"); path != "" {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "zeroidctl", "config.json"), nil
}

func readConfig() (configFile, error) {
	path, err := configPath()
	if err != nil {
		return configFile{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return configFile{}, nil
	}
	if err != nil {
		return configFile{}, err
	}
	var cfg configFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return configFile{}, fmt.Errorf("config file is corrupted (%s): %w", path, err)
	}
	return cfg, nil
}

func writeConfig(cfg configFile) error {
	path, err := configPath()
	if err != nil {
		return err
	}
	// Rename must replace the same file readConfig followed, not its symlink.
	info, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if info != nil && info.Mode()&os.ModeSymlink != 0 {
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".zeroidctl-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(append(data, '\n'))
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// loadProfile returns one named profile, or nil when it is absent.
func loadProfile(name string) (*profile, error) {
	cfg, err := readConfig()
	if err != nil {
		return nil, err
	}
	if p, ok := cfg.Profiles[name]; ok {
		return &p, nil
	}
	return nil, nil
}
