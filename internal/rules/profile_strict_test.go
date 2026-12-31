package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func writeProfile(t *testing.T, dir, name, body string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write rule file %s: %v", name, err)
	}
	return path
}

func TestLoadAllRejectsUnknownProfileFields(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeProfile(t, dir, "typo.json", `{"profile_name":"typo-profile","whitelist":["^uptime$"]}`)

	_, err := NewEngine(dir)
	if err == nil {
		t.Fatal("expected a profile with an unknown field to be refused")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadAllRejectsProfileWithoutWhitelist(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
	}{
		{
			name: "blacklist only",
			body: `{"profile_name":"no-whitelist","blacklist_regex":["^rm$"]}`,
		},
		{
			name: "empty whitelist arrays",
			body: `{"profile_name":"no-whitelist","whitelist_regex":[],"executable_whitelist_regex":[],"arguments_whitelist_regex":[]}`,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			writeProfile(t, dir, "profile.json", tc.body)

			_, err := NewEngine(dir)
			if err == nil {
				t.Fatal("expected a profile without whitelist patterns to be refused")
			}
			if !strings.Contains(err.Error(), "no whitelist") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestLoadAllAcceptsExplicitAllowAllProfile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeProfile(t, dir, "allow-all.json", `{
  "profile_name": "allow-all",
  "allow_all_commands": true,
  "blacklist_regex": ["^rm(\\s|$)"]
}`)

	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("load explicit allow-all profile: %v", err)
	}

	allowed, err := command.Parse("uptime")
	if err != nil {
		t.Fatalf("parse allowed command: %v", err)
	}
	if got := engine.Validate("allow-all", allowed); !got.Passed {
		t.Fatalf("expected non-blacklisted command to pass, got %q", got.Reason)
	}

	blocked, err := command.Parse("rm -rf /tmp/demo")
	if err != nil {
		t.Fatalf("parse blocked command: %v", err)
	}
	if got := engine.Validate("allow-all", blocked); got.Passed {
		t.Fatal("expected blacklist to block command in explicit allow-all profile")
	}
}

func TestLoadAllAcceptsSingleWhitelistLayer(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeProfile(t, dir, "exec-only.json", `{
  "profile_name": "exec-only",
  "executable_whitelist_regex": ["^uptime$"]
}`)

	if _, err := NewEngine(dir); err != nil {
		t.Fatalf("expected a single whitelist layer to satisfy the profile check: %v", err)
	}
}

func TestLoadAllKeepsPreviousProfilesWhenReloadFails(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeProfile(t, dir, "demo.json", `{"profile_name":"demo-profile","whitelist_regex":["^uptime$"]}`)

	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	allowed, err := command.Parse("uptime")
	if err != nil {
		t.Fatalf("parse allowed command: %v", err)
	}
	denied, err := command.Parse("id")
	if err != nil {
		t.Fatalf("parse denied command: %v", err)
	}

	badBodies := []string{
		`{"profile_name":"demo-profile","whitelist":["^id$"]}`,
		`{"profile_name":"demo-profile","whitelist_regex":["("]}`,
		`{"profile_name":"demo-profile","blacklist_regex":["^rm$"]}`,
	}

	for _, body := range badBodies {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write broken profile: %v", err)
		}
		if err := engine.LoadAll(); err == nil {
			t.Fatalf("expected reload to fail for %s", body)
		}

		if got := engine.ProfileNames(); len(got) != 1 || got[0] != "demo-profile" {
			t.Fatalf("expected previous profile list to survive failed reload, got %v", got)
		}
		if got := engine.Validate("demo-profile", allowed); !got.Passed {
			t.Fatalf("expected previous whitelist to stay active: %q", got.Reason)
		}
		if got := engine.Validate("demo-profile", denied); got.Passed {
			t.Fatal("expected previous whitelist to keep refusing other commands")
		}
	}
}
