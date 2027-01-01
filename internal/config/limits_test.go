// Package config defines the host config file, its validation and its
// defaults, including the per-host command limits.
package config

import (
	"strings"
	"testing"
)

func TestCommandLimitsDefaultWhenUnset(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`"
}`)

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}

	if cfg.MaxCommandsPerMinute != 30 {
		t.Fatalf("default max_commands_per_minute = %d, want 30", cfg.MaxCommandsPerMinute)
	}
	if cfg.MaxConcurrentCommands != 4 {
		t.Fatalf("default max_concurrent_commands = %d, want 4", cfg.MaxConcurrentCommands)
	}
}

func TestCommandLimitsFromTheHostFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "max_commands_per_minute": 120,
  "max_concurrent_commands": 8
}`)

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}

	if cfg.MaxCommandsPerMinute != 120 {
		t.Fatalf("max_commands_per_minute = %d, want 120", cfg.MaxCommandsPerMinute)
	}
	if cfg.MaxConcurrentCommands != 8 {
		t.Fatalf("max_concurrent_commands = %d, want 8", cfg.MaxConcurrentCommands)
	}
}

func TestCommandLimitsRefuseNegativeValues(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		field string
		value string
	}{
		{name: "commands per minute", field: "max_commands_per_minute", value: "-1"},
		{name: "concurrent commands", field: "max_concurrent_commands", value: "-1"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "`+tc.field+`": `+tc.value+`
}`)

			_, err := LoadHostConfig(path)
			if err == nil {
				t.Fatalf("%s = %s was accepted", tc.field, tc.value)
			}
			if !strings.Contains(err.Error(), tc.field+" must not be negative") {
				t.Fatalf("unexpected error for %s: %v", tc.field, err)
			}
		})
	}
}
