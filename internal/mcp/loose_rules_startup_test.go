package mcp

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/rules"
)

func TestLooseRuleSummaryNamesCountAndCommand(t *testing.T) {
	t.Parallel()

	if got := looseRuleSummary(nil); got != "" {
		t.Fatalf("empty findings printed %q", got)
	}
	findings := []rules.LooseRule{
		{Profile: "p", Rule: rules.RuleOpenPath, Pattern: "^cat\\s+\\S+$"},
		{Profile: "p", Rule: rules.RuleSudoOpen, Pattern: "^sudo\\s+\\S+$"},
	}
	got := looseRuleSummary(findings)
	for _, want := range []string{"2 loose-rule warning(s)", "aegis-ssh-mcp check"} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary %q missing %q", got, want)
		}
	}
}

func TestServerStartsWithALooseRuleProfile(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	for _, dir := range []string{configsDir, rulesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	loose := `{"profile_name":"loose","executable_whitelist_regex":["^bash$"],"whitelist_regex":["^bash(\\s+.*)?$"]}`
	if err := os.WriteFile(filepath.Join(rulesDir, "loose.json"), []byte(loose), 0o600); err != nil {
		t.Fatalf("write rule file: %v", err)
	}

	server, err := NewAegisServer(configsDir, rulesDir, audit.NewWithWriter(io.Discard))
	if err != nil {
		t.Fatalf("server refused to start with a loose rule profile: %v", err)
	}
	t.Cleanup(server.Stop)
	if findings := server.ruleEngine.AllLooseRules(); len(findings) == 0 {
		t.Fatal("expected the loose rule profile to be reported")
	}
}
