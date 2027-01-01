package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func TestValidationReasonsReportPositionWithoutEchoingTokens(t *testing.T) {
	t.Parallel()

	const syntheticToken = "SYNTHETIC-TOKEN-9f3a"
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "probe.json"), []byte(`{
  "profile_name": "probe",
  "executable_whitelist_regex": ["^uptime$"],
  "executable_blacklist_regex": ["mkfs"]
}`), 0o600)
	if err != nil {
		t.Fatalf("write rule file: %v", err)
	}

	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	cases := []struct {
		name    string
		command string
		want    string
	}{
		{
			name:    "grep long option",
			command: "uptime | grep --" + syntheticToken,
			want:    "pipeline segment 2 option at argument 1 is not allowed for grep pipeline filters",
		},
		{
			name:    "grep short option",
			command: "uptime | grep -" + syntheticToken,
			want:    "pipeline segment 2 option at argument 1 is not allowed for grep pipeline filters",
		},
		{
			name:    "grep option after value flag",
			command: "uptime | grep -m 5 --" + syntheticToken + " pattern",
			want:    "pipeline segment 2 option at argument 3 is not allowed for grep pipeline filters",
		},
		{
			name:    "grep missing option value",
			command: "uptime | grep -m",
			want:    "pipeline segment 2 option at argument 1 requires a value",
		},
		{
			name:    "option-only long option",
			command: "uptime | head --" + syntheticToken,
			want:    "pipeline segment 2 option at argument 1 is not allowed for head pipeline filters",
		},
		{
			name:    "option-only combined option",
			command: "uptime | head -q" + syntheticToken,
			want:    "pipeline segment 2 option at argument 1 is not allowed for head pipeline filters",
		},
		{
			name:    "option-only missing option value",
			command: "uptime | head -n",
			want:    "pipeline segment 2 option at argument 1 requires a value",
		},
		{
			name:    "tr option",
			command: "uptime | tr --" + syntheticToken + " a b",
			want:    "pipeline segment 2 option at argument 1 is not allowed for tr pipeline filters",
		},
		{
			name:    "pipeline executable",
			command: "uptime | " + syntheticToken,
			want:    "pipeline segment 2 executable is not an allowed pipeline filter",
		},
		{
			name:    "executable blacklist",
			command: syntheticToken + "-mkfs-x foo",
			want:    "command executable matches blacklist pattern /mkfs/",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command: %v", err)
			}
			got := engine.Validate("probe", parsed)
			if got.Passed {
				t.Fatalf("expected command to be rejected")
			}
			if strings.Contains(got.Reason, syntheticToken) {
				t.Fatalf("reason echoed the rejected token: %q", got.Reason)
			}
			if got.Reason != tc.want {
				t.Fatalf("got reason %q, want %q", got.Reason, tc.want)
			}
		})
	}
}
