package rules

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

const baseProfile = `{
  "profile_name": "test-readonly",
  "executable_whitelist_regex": [
    "^df$",
    "^uptime$"
  ],
  "whitelist_regex": [
    "^df$",
    "^uptime$"
  ],
  "blacklist_regex": [
    ";"
  ]
}
`

func TestValidateRulePatternRequiresAnchorsAndValidRegex(t *testing.T) {
	t.Parallel()

	valid := []string{"^uptime$", `^df(\s+-h)?$`, `^echo a\$b$`, `^echo a\\$`}
	for _, pattern := range valid {
		if err := ValidateRulePattern(pattern); err != nil {
			t.Errorf("valid pattern %q refused: %v", pattern, err)
		}
	}

	invalid := []struct {
		name    string
		pattern string
		want    string
	}{
		{"empty", "", "must not be empty"},
		{"blank", "   ", "must not be empty"},
		{"missing start anchor", "uptime$", "must start with ^"},
		{"missing end anchor", "^uptime", "must end with an unescaped $"},
		{"escaped end anchor", `^uptime\$`, "must end with an unescaped $"},
		{"invalid regex", "^df[$", "not a valid regular expression"},
		{"newline", "^df$\n^uptime$", "must be a single line"},
		{"too long", "^" + strings.Repeat("a", MaxRequestRuleLength) + "$", "longer than"},
	}
	for _, tc := range invalid {
		err := ValidateRulePattern(tc.pattern)
		if err == nil {
			t.Errorf("%s: pattern %q was accepted", tc.name, tc.pattern)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not contain %q", tc.name, err.Error(), tc.want)
		}
	}
}

func TestPrepareProfileWithRuleAppendsAndLoads(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "test-readonly.json")
	if err := os.WriteFile(path, []byte(baseProfile), 0o644); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	pattern := `^df -i$`

	updated, candidate, err := PrepareProfileWithRule(dir, path, []byte(baseProfile), pattern)
	if err != nil {
		t.Fatalf("prepare profile: %v", err)
	}
	if candidate.ProfileName != "test-readonly" || len(candidate.WhitelistRegex) != 3 ||
		candidate.WhitelistRegex[2] != pattern {
		t.Fatalf("candidate profile = %+v, want appended rule %q", candidate, pattern)
	}
	text := string(updated)
	if strings.Count(text, pattern) != 1 {
		t.Fatalf("updated profile holds %d copies of the rule:\n%s", strings.Count(text, pattern), text)
	}
	for _, untouched := range []string{
		"\"executable_whitelist_regex\": [\n    \"^df$\",\n    \"^uptime$\"\n  ]",
		"\"blacklist_regex\": [\n    \";\"\n  ]",
	} {
		if !strings.Contains(text, untouched) {
			t.Errorf("updated profile changed untouched text %q:\n%s", untouched, text)
		}
	}

	// The updated document must load through the normal engine and admit the
	// requested command while refusing its neighbours.
	if err := os.WriteFile(path, updated, 0o644); err != nil {
		t.Fatalf("write updated profile: %v", err)
	}
	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("engine reload: %v", err)
	}
	requireProfileAllows(t, engine, "df -i")
	requireProfileRefuses(t, engine, "df -i extra")
	requireProfileRefuses(t, engine, "df --help")
	requireProfileAllows(t, engine, "df")
}

func TestPrepareProfileRefusesBadOrDuplicateRule(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "test-readonly.json")
	if err := os.WriteFile(path, []byte(baseProfile), 0o644); err != nil {
		t.Fatalf("write profile: %v", err)
	}

	if _, _, err := PrepareProfileWithRule(dir, path, []byte(baseProfile), "^df$"); !errors.Is(err, ErrRuleAlreadyPresent) {
		t.Fatalf("duplicate rule error = %v, want ErrRuleAlreadyPresent", err)
	}
	for _, pattern := range []string{"df -i", "^df[$", `^df\$`, ""} {
		if updated, _, err := PrepareProfileWithRule(dir, path, []byte(baseProfile), pattern); err == nil || updated != nil {
			t.Errorf("invalid pattern %q returned data %q and error %v", pattern, updated, err)
		}
	}
}

func TestPrepareProfileAddsWhitelistKeyAndHandlesEmptyArray(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "no-whitelist.json")
	noWhitelist := `{
  "profile_name": "no-whitelist",
  "executable_whitelist_regex": [
    "^df$"
  ]
}
`
	if err := os.WriteFile(path, []byte(noWhitelist), 0o644); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	updated, candidate, err := PrepareProfileWithRule(dir, path, []byte(noWhitelist), `^df -i$`)
	if err != nil {
		t.Fatalf("prepare profile without key: %v", err)
	}
	if len(candidate.WhitelistRegex) != 1 || candidate.WhitelistRegex[0] != `^df -i$` {
		t.Fatalf("candidate whitelist = %v", candidate.WhitelistRegex)
	}
	if _, err := parseProfileData(updated, path); err != nil {
		t.Fatalf("updated profile without key does not parse: %v\n%s", err, updated)
	}

	emptyPath := filepath.Join(dir, "empty-list.json")
	emptyList := `{
  "profile_name": "empty-list",
  "allow_all_commands": true,
  "whitelist_regex": []
}
`
	if err := os.WriteFile(emptyPath, []byte(emptyList), 0o644); err != nil {
		t.Fatalf("write empty-list profile: %v", err)
	}
	updated, candidate, err = PrepareProfileWithRule(dir, emptyPath, []byte(emptyList), `^df -i$`)
	if err != nil {
		t.Fatalf("prepare profile with empty array: %v", err)
	}
	if len(candidate.WhitelistRegex) != 1 || candidate.WhitelistRegex[0] != `^df -i$` {
		t.Fatalf("candidate whitelist = %v", candidate.WhitelistRegex)
	}
	if !strings.Contains(string(updated), "\"whitelist_regex\": [\"^df -i$\"]") {
		t.Fatalf("empty array update layout unexpected:\n%s", updated)
	}
}

func TestPrepareProfileRefusesWhenRulesDirectoryWouldNotReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "test-readonly.json")
	if err := os.WriteFile(path, []byte(baseProfile), 0o644); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte("{"), 0o644); err != nil {
		t.Fatalf("write broken profile: %v", err)
	}
	if _, _, err := PrepareProfileWithRule(dir, path, []byte(baseProfile), `^df -i$`); err == nil ||
		!strings.Contains(err.Error(), "rules directory would not reload") {
		t.Fatalf("broken sibling error = %v, want a rules directory refusal", err)
	}

	// A duplicate profile name in a sibling also blocks the reload.
	if err := os.Remove(filepath.Join(dir, "broken.json")); err != nil {
		t.Fatalf("remove broken profile: %v", err)
	}
	duplicate := baseProfile
	if err := os.WriteFile(filepath.Join(dir, "copy.json"), []byte(duplicate), 0o644); err != nil {
		t.Fatalf("write duplicate profile: %v", err)
	}
	if _, _, err := PrepareProfileWithRule(dir, path, []byte(baseProfile), `^df -i$`); err == nil ||
		!strings.Contains(err.Error(), "duplicate rule profile") {
		t.Fatalf("duplicate profile error = %v, want a duplicate refusal", err)
	}
}

func TestValidateWithProfileMatchesEngineValidate(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "test-readonly.json")
	if err := os.WriteFile(path, []byte(baseProfile), 0o644); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	profile, err := loadProfile(path)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}

	commands := []string{"df", "df -h", "df; id", "uptime", "uptime extra", "df | head", "rm -rf /", "df .."}
	for _, raw := range commands {
		parsed, err := command.Parse(raw)
		if err != nil {
			continue
		}
		engineResult := engine.Validate("test-readonly", parsed)
		directResult := ValidateWithProfile("test-readonly", profile, parsed)
		if engineResult != directResult {
			t.Errorf("command %q: engine result %+v differs from ValidateWithProfile %+v", raw, engineResult, directResult)
		}
	}
}

func requireProfileAllows(t *testing.T, engine *Engine, raw string) {
	t.Helper()
	if !testProfileAllows(engine, raw) {
		t.Fatalf("command %q was refused, want allowed", raw)
	}
}

func requireProfileRefuses(t *testing.T, engine *Engine, raw string) {
	t.Helper()
	if testProfileAllows(engine, raw) {
		t.Fatalf("command %q was allowed, want refused", raw)
	}
}

func testProfileAllows(engine *Engine, raw string) bool {
	parsed, err := command.Parse(raw)
	if err != nil {
		return false
	}
	return engine.Validate("test-readonly", parsed).Passed
}
