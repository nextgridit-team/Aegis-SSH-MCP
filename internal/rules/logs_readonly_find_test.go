package rules

import (
	"path/filepath"
	"testing"

	"aegis-ssh-mcp/internal/command"
)

func TestBundledLogsReadonlyFindCommands(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	cases := []struct {
		name    string
		command string
		allowed bool
	}{
		{name: "basic directory listing", command: "find /var/log -maxdepth 1", allowed: true},
		{name: "directory with trailing slash", command: "find /var/log/ -maxdepth 1 -type d", allowed: true},
		{name: "type filter", command: "find /var/log -maxdepth 2 -type f", allowed: true},
		{name: "name filter", command: "find /var/log -maxdepth 2 -name '*.log'", allowed: true},
		{name: "combined filters", command: "find /var/log/nginx -maxdepth 3 -type f -name access.log -mtime -7", allowed: true},
		{name: "empty filter", command: "find /var/log -maxdepth 1 -type d -empty", allowed: true},
		{name: "size filter", command: "find /var/log -maxdepth 1 -size +10M -print", allowed: true},
		{name: "path filter", command: "find /var/log -maxdepth 4 -path '/var/log/nginx/*' -type f", allowed: true},
		{name: "refused action form one", command: "find /var/log -maxdepth 1 -execdir cat /etc/shadow +", allowed: false},
		{name: "refused action form two", command: "find /var/log -maxdepth 1 -okdir cat /etc/shadow /dev/null +", allowed: false},
		{name: "refused action form three", command: "find /var/log -maxdepth 1 -exec cat /etc/shadow +", allowed: false},
		{name: "refused action form four", command: "find /var/log -maxdepth 1 -ok cat /etc/shadow +", allowed: false},
		{name: "refused output form one", command: "find /var/log -maxdepth 1 -fprint /tmp/out", allowed: false},
		{name: "refused output form two", command: "find /var/log -maxdepth 1 -fprint0 /tmp/out", allowed: false},
		{name: "refused output form three", command: "find /var/log -maxdepth 1 -fprintf /tmp/out %p", allowed: false},
		{name: "refused output form four", command: "find /var/log -maxdepth 1 -fls /tmp/out", allowed: false},
		{name: "refused delete form", command: "find /var/log -maxdepth 1 -delete", allowed: false},
		{name: "refused after filter", command: "find /var/log -maxdepth 2 -type f -name '*.log' -execdir cat /etc/shadow +", allowed: false},
		{name: "refused output after filter", command: "find /var/log -maxdepth 2 -type f -fprint /tmp/out", allowed: false},
		{name: "refused other directory", command: "find /etc -maxdepth 1 -name passwd", allowed: false},
		{name: "refused similar directory", command: "find /var/log2 -maxdepth 1 -type f", allowed: false},
		{name: "refused parent path", command: "find /var/log/../etc -maxdepth 1 -type f", allowed: false},
		{name: "refused leading option", command: "find -L /var/log -maxdepth 1 -type f", allowed: false},
		{name: "refused combined predicate", command: "find /var/log -maxdepth 1 -type f -a -name access.log", allowed: false},
		{name: "refused equals output", command: "find /var/log -maxdepth 1 -fprint=/tmp/out", allowed: false},
		{name: "refused extra operand", command: "find /var/log -maxdepth 1 /root -name shadow", allowed: false},
		{name: "refused second directory", command: "find /var/log /etc -maxdepth 1 -type f", allowed: false},
		{name: "refused equals depth", command: "find /var/log -maxdepth=1 -type f", allowed: false},
		{name: "refused equals name", command: "find /var/log -maxdepth 1 -name=access.log", allowed: false},
		{name: "refused missing value", command: "find /var/log -maxdepth 1 -name", allowed: false},
		{name: "refused trailing operand", command: "find /var/log -maxdepth 1 -type f extra", allowed: false},
		{name: "refused unlisted option", command: "find /var/log -maxdepth 1 -printf %p", allowed: false},
		{name: "refused combined type", command: "find /var/log -maxdepth 1 -type ff", allowed: false},
		{name: "refused or action", command: "find /var/log -maxdepth 1 -type f -o -fprint /tmp/out", allowed: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}

			got := engine.Validate("logs-readonly", parsed)
			if got.Passed != tc.allowed {
				t.Fatalf("command %q: got passed=%v reason=%q want %v", tc.command, got.Passed, got.Reason, tc.allowed)
			}
		})
	}
}

func TestBundledLogsReadonlyLsFlagForms(t *testing.T) {
	t.Parallel()

	engine, err := NewEngine(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("load bundled profiles: %v", err)
	}

	cases := []struct {
		name    string
		command string
	}{
		{name: "combined short flags", command: "ls -fls /var/log"},
		{name: "separate short flags", command: "ls -f -l -s /var/log"},
		{name: "combined short flags on file", command: "ls -lsh /var/log/syslog"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse command %q: %v", tc.command, err)
			}

			got := engine.Validate("logs-readonly", parsed)
			if !got.Passed {
				t.Fatalf("command %q: got passed=%v reason=%q want true", tc.command, got.Passed, got.Reason)
			}
		})
	}
}
