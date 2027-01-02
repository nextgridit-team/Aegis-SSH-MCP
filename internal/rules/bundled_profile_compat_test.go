package rules

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// previousProfile is the rule profile shape the release published before
// loose-rule reporting knew about lint_exceptions.  Bundled profile files must
// stay decodable by that strict decoder so an existing image keeps starting
// when the installer downloads these files.
type previousProfile struct {
	ProfileName              string   `json:"profile_name"`
	WhitelistRegex           []string `json:"whitelist_regex"`
	BlacklistRegex           []string `json:"blacklist_regex"`
	ExecutableWhitelistRegex []string `json:"executable_whitelist_regex"`
	ExecutableBlacklistRegex []string `json:"executable_blacklist_regex"`
	ArgumentsWhitelistRegex  []string `json:"arguments_whitelist_regex"`
	ArgumentsBlacklistRegex  []string `json:"arguments_blacklist_regex"`
	AllowAllCommands         bool     `json:"allow_all_commands"`
}

func TestBundledProfilesLoadWithPreviousReleaseFields(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("read bundled rules: %v", err)
	}
	var checked int
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		checked++
		path := filepath.Join("..", "..", "rules", entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		var profile previousProfile
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&profile); err != nil {
			t.Errorf("bundled profile %s does not load with the previous release's decoder: %v", entry.Name(), err)
			continue
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			t.Errorf("bundled profile %s has trailing content the previous release rejects", entry.Name())
			continue
		}
		if strings.TrimSpace(profile.ProfileName) == "" {
			t.Errorf("bundled profile %s has no profile_name", entry.Name())
		}
	}
	if checked == 0 {
		t.Fatal("no bundled rule profiles found")
	}
}

func TestBundledProfilesUseSidecarExceptionsOnly(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("read bundled rules: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := os.ReadFile(filepath.Join("..", "..", "rules", entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		if strings.Contains(string(data), `"lint_exceptions"`) {
			t.Errorf("%s carries inline lint_exceptions; bundled profiles record them in a sidecar", entry.Name())
		}
	}
}
