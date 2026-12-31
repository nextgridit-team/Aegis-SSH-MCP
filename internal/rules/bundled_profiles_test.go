// Package rules provides rule profile loading and command validation.
package rules

import (
	"path/filepath"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func loadBundledEngine(t *testing.T) *Engine {
	t.Helper()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}
	return engine
}

func TestReadonlySafeEnvAndPrintenvEntries(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)

	cases := []struct {
		name    string
		command string
		allowed bool
	}{
		{name: "bare env", command: "env", allowed: true},
		{name: "bare printenv", command: "printenv", allowed: true},
		{name: "env with program", command: "env cat /etc/shadow", allowed: false},
		{name: "env with shell", command: "env bash -c 'cat /etc/shadow'", allowed: false},
		{name: "env with copy", command: "env cp /etc/shadow /tmp/leaked", allowed: false},
		{name: "env with sed", command: "env sed -n 1p /etc/shadow", allowed: false},
		{name: "env with assignment and program", command: "env FOO=bar cat /etc/shadow", allowed: false},
		{name: "env with option", command: "env -i", allowed: false},
		{name: "printenv with variable", command: "printenv PATH", allowed: false},
		{name: "printenv with two variables", command: "printenv PATH HOME", allowed: false},
		{name: "printenv with option", command: "printenv -0", allowed: false},
		{name: "cat shadow refused", command: "cat /etc/shadow", allowed: false},
		{name: "bash refused", command: "bash -c 'cat /etc/shadow'", allowed: false},
		{name: "cp refused", command: "cp /etc/shadow /tmp/leaked", allowed: false},
		{name: "sed refused", command: "sed -n 1p /etc/shadow", allowed: false},
		{name: "cat os-release allowed", command: "cat /etc/os-release", allowed: true},
		{name: "uptime allowed", command: "uptime", allowed: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}

			got := engine.Validate("readonly-safe", parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("readonly-safe command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}

func TestBundledProfilesRefuseProgramRunnerExecutables(t *testing.T) {
	t.Parallel()

	engine := loadBundledEngine(t)
	runnerCommands := []string{
		"env /bin/true",
		"env -i /bin/true",
		"nohup /bin/true",
		"setsid /bin/true",
		"timeout 5 /bin/true",
		"nice /bin/true",
		"ionice /bin/true",
		"xargs /bin/true",
		"stdbuf -oL /bin/true",
		"chroot / /bin/true",
		"watch -n 1 /bin/true",
		"flock /tmp/lock /bin/true",
		"taskset 1 /bin/true",
	}

	for _, profile := range engine.ProfileNames() {
		for _, cmdText := range runnerCommands {
			parsed, err := command.Parse(cmdText)
			if err != nil {
				t.Fatalf("profile %s: parse command %q: %v", profile, cmdText, err)
			}
			if got := engine.Validate(profile, parsed); got.Passed {
				t.Errorf("profile %s allows runner command %q: %s", profile, cmdText, got.Reason)
			}
		}
	}
}
