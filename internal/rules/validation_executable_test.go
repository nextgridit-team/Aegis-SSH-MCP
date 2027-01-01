package rules

import (
	"os"
	"path/filepath"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func TestValidateReportsWhitelistedExecutableOnFailure(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	profile := `{
  "profile_name": "sample-readonly",
  "executable_whitelist_regex": ["^uptime$"],
  "whitelist_regex": ["^uptime$"]
}`
	if err := os.WriteFile(filepath.Join(dir, "sample-readonly.json"), []byte(profile), 0o600); err != nil {
		t.Fatalf("write rule file: %v", err)
	}
	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	refusedExec, err := command.Parse("SYNTHETIC-EXE-KEY-1a2b foo")
	if err != nil {
		t.Fatalf("parse refused-executable command: %v", err)
	}
	if result := engine.Validate("sample-readonly", refusedExec); result.Passed || result.ExecutableWhitelisted {
		t.Fatalf("refused executable must not report whitelisted: %+v", result)
	}

	refusedArgs, err := command.Parse("uptime foo")
	if err != nil {
		t.Fatalf("parse refused-arguments command: %v", err)
	}
	if result := engine.Validate("sample-readonly", refusedArgs); result.Passed || !result.ExecutableWhitelisted {
		t.Fatalf("whitelisted executable must stay whitelisted on a later refusal: %+v", result)
	}

	allowed, err := command.Parse("uptime")
	if err != nil {
		t.Fatalf("parse allowed command: %v", err)
	}
	if result := engine.Validate("sample-readonly", allowed); !result.Passed || !result.ExecutableWhitelisted {
		t.Fatalf("accepted command must report whitelisted: %+v", result)
	}
}
