package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
	"aegis-ssh-mcp/internal/rulerequest"
	"aegis-ssh-mcp/internal/rules"
)

const cliHostConfig = `{
  "config_type": "host",
  "alias": "alpha-host",
  "host_ip": "192.0.2.10",
  "ssh_port": 22,
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/alpha-host_ed25519",
  "rule_profile": "test-readonly",
  "timeout_seconds": 30,
  "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "api_keys": [
    "synthetic-token-alpha"
  ]
}
`

const cliRuleProfile = `{
  "profile_name": "test-readonly",
  "executable_whitelist_regex": [
    "^df$"
  ],
  "whitelist_regex": [
    "^df$"
  ],
  "blacklist_regex": [
    ";"
  ]
}
`

func TestRunRequestsCommandListsAndApprovesThroughResolvedDirs(t *testing.T) {
	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	for _, dir := range []string{configsDir, rulesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	if err := os.WriteFile(filepath.Join(configsDir, "alpha-host.json"), []byte(cliHostConfig), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "test-readonly.json"), []byte(cliRuleProfile), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	t.Setenv("AEGIS_CONFIGS_DIR", configsDir)
	t.Setenv("AEGIS_RULES_DIR", rulesDir)
	t.Setenv("AEGIS_STATE_DIR", "")

	stateDir := rulerequest.ResolveStateDir(configsDir)
	if stateDir != filepath.Join(root, "state") {
		t.Fatalf("resolved state dir = %q, want %q", stateDir, filepath.Join(root, "state"))
	}
	store, err := rulerequest.Open(filepath.Join(stateDir, rulerequest.StateFileName))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	request, _, err := store.File("alpha-host", "", "df -i", "^df -i$")
	if err != nil {
		t.Fatalf("file request: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := runRequestsCommand([]string{"list"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list code = %d, stderr = %q", code, stderr.String())
	}
	for _, want := range []string{"Pending rule requests: 1", request.ID, "df -i", "^df -i$"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("list output missing %q:\n%s", want, stdout.String())
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := runRequestsCommand([]string{"approve", request.ID, "--yes"}, &stdout, &stderr); code != 0 {
		t.Fatalf("approve code = %d, stderr = %q", code, stderr.String())
	}
	engine, err := rules.NewEngine(rulesDir)
	if err != nil {
		t.Fatalf("reload rules: %v", err)
	}
	parsed, err := command.Parse("df -i")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if result := engine.Validate("test-readonly", parsed); !result.Passed {
		t.Fatalf("approved rule not active after reload: %s", result.Reason)
	}
	decisions, err := store.PendingDecisions()
	if err != nil || len(decisions) != 1 {
		t.Fatalf("decisions = %+v, err = %v", decisions, err)
	}
	if decisions[0].Operator == "" || decisions[0].Operator == "unknown" {
		t.Fatalf("operator label was not resolved from the OS account: %q", decisions[0].Operator)
	}
}

func TestOperatorLabelIsValid(t *testing.T) {
	label := operatorLabel()
	if err := rulerequest.ValidateOperator(label); err != nil {
		t.Fatalf("operator label %q is invalid: %v", label, err)
	}
}
