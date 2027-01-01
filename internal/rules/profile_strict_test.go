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

func TestLoadAllRejectsRepeatedProfileFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
		key  string
	}{
		{
			name: "duplicated blacklist",
			body: `{"profile_name":"probe","whitelist_regex":["^uptime$"],"blacklist_regex":["^rm(\\s|$)"],"blacklist_regex":[]}`,
			key:  "blacklist_regex",
		},
		{
			name: "duplicated whitelist with different case",
			body: `{"profile_name":"probe","whitelist_regex":["^uptime$"],"Whitelist_Regex":["^id$"]}`,
			key:  "Whitelist_Regex",
		},
		{
			name: "duplicated profile name",
			body: `{"profile_name":"probe","profile_name":"probe-two","whitelist_regex":["^uptime$"]}`,
			key:  "profile_name",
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
				t.Fatal("expected a profile that repeats a field name to be refused")
			}
			if !strings.Contains(err.Error(), "duplicate object key") {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("expected error to name the repeated key, got %v", err)
			}
		})
	}
}

func TestLoadAllRejectsEmptyPatternEntries(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		body  string
		field string
	}{
		{
			name:  "empty whitelist entry",
			body:  `{"profile_name":"empty","whitelist_regex":[""]}`,
			field: "whitelist",
		},
		{
			name:  "empty executable whitelist entry",
			body:  `{"profile_name":"empty","executable_whitelist_regex":["^uptime$",""]}`,
			field: "executable whitelist",
		},
		{
			name:  "blank arguments whitelist entry",
			body:  `{"profile_name":"empty","arguments_whitelist_regex":[" "]} `,
			field: "arguments whitelist",
		},
		{
			name:  "empty blacklist entry",
			body:  `{"profile_name":"empty","whitelist_regex":["^uptime$"],"blacklist_regex":[""]}`,
			field: "blacklist",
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
				t.Fatal("expected a profile with an empty pattern entry to be refused")
			}
			if !strings.Contains(err.Error(), "must not be empty") {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("expected error to name the field, got %v", err)
			}
		})
	}
}

func TestLoadAllAcceptsVisibleCatchAllPattern(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeProfile(t, dir, "catch-all.json", `{"profile_name":"catch-all","whitelist_regex":[".*"]}`)

	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("expected an explicit catch-all pattern to load: %v", err)
	}

	parsed, err := command.Parse("id")
	if err != nil {
		t.Fatalf("parse command: %v", err)
	}
	if got := engine.Validate("catch-all", parsed); !got.Passed {
		t.Fatalf("expected the catch-all pattern to allow the command, got %q", got.Reason)
	}
}
