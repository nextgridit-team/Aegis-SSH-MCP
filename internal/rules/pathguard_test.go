package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func TestValidateRejectsParentPathSegments(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	cases := []struct {
		profile string
		command string
	}{
		{profile: "debian-readonly", command: "cat /var/log/../../etc/passwd"},
		{profile: "debian-ops", command: "cat /var/log/../../etc/passwd"},
		{profile: "logs-readonly", command: "cat /var/log/../../etc/passwd"},
		{profile: "ubuntu-readonly", command: "cat /var/log/../../etc/passwd"},
		{profile: "rhel-readonly", command: "cat /var/log/../../etc/passwd"},
		{profile: "proxmox-readonly", command: "cat /var/log/../../etc/passwd"},
		{profile: "proxmox-ops", command: "cat /var/log/../../etc/passwd"},
		{profile: "readonly-safe", command: "cat /etc/../etc/passwd"},
		{profile: "docker-readonly", command: "cat /var/log/../../etc/passwd"},
		{profile: "debian-readonly", command: "hostname newname"},
		{profile: "debian-readonly", command: "cat /etc/os-release /etc/passwd"},
		{profile: "debian-ops", command: "cat /var/log/syslog /etc/passwd"},
		{profile: "logs-readonly", command: "cat /var/log/syslog /etc/passwd"},
	}
	for _, tc := range cases {
		parsed, err := command.Parse(tc.command)
		if err != nil {
			t.Fatalf("parse command %q: %v", tc.command, err)
		}
		result := engine.Validate(tc.profile, parsed)
		if result.Passed {
			t.Fatalf("profile %s accepted %q", tc.profile, tc.command)
		}
		if strings.Contains(result.Reason, "passwd") {
			t.Fatalf("profile %s reason echoed an argument: %q", tc.profile, result.Reason)
		}
	}
}

func TestValidatePathGuardAppliesToAllProfiles(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}
	parsed, err := command.Parse("cat /etc/../etc/passwd")
	if err != nil {
		t.Fatalf("parse command: %v", err)
	}
	for _, profile := range engine.ProfileNames() {
		result := engine.Validate(profile, parsed)
		if result.Passed {
			t.Fatalf("profile %s accepted a parent path segment", profile)
		}
		if !strings.Contains(result.Reason, "parent directory") {
			t.Fatalf("profile %s reason %q does not name the path guard", profile, result.Reason)
		}
	}
}

func TestValidatePathGuardEdgeCases(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.json"), []byte(`{
  "profile_name": "custom-readonly",
  "executable_whitelist_regex": ["^cat$", "^ls$"],
  "whitelist_regex": ["^cat(\\s+.*)?$", "^ls(\\s+.*)?$"]
}`), 0o600)
	if err != nil {
		t.Fatalf("write rule file: %v", err)
	}
	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	allowed := []string{
		"cat /var/log/syslog",
		"cat a..b",
		"ls /var/log",
	}
	for _, raw := range allowed {
		parsed, err := command.Parse(raw)
		if err != nil {
			t.Fatalf("parse allowed command %q: %v", raw, err)
		}
		if result := engine.Validate("custom-readonly", parsed); !result.Passed {
			t.Fatalf("expected %q to pass, got %q", raw, result.Reason)
		}
	}

	refused := []string{
		"cat ../secret",
		"cat /var/log/../passwd",
		"cat --file=../secret",
		"cat --file=/var/log/../../etc/passwd",
		"cat a/../b",
		"ls ..",
		"ls /tmp/..",
	}
	for _, raw := range refused {
		parsed, err := command.Parse(raw)
		if err != nil {
			t.Fatalf("parse refused command %q: %v", raw, err)
		}
		result := engine.Validate("custom-readonly", parsed)
		if result.Passed {
			t.Fatalf("expected %q to be refused", raw)
		}
		if strings.Contains(result.Reason, "secret") {
			t.Fatalf("reason echoed an argument for %q: %q", raw, result.Reason)
		}
	}
}
