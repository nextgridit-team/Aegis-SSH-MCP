// Package ruleadmin implements the operator's command-line interface for
// pending rule requests: list them, approve one (writing the rule into the
// host's rule profile) and deny one (remembering a cooldown).
//
// The command runs where the operator already controls the gateway and its
// files.  It accepts no input from the MCP caller side and adds no network
// listener.
package ruleadmin

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"aegis-ssh-mcp/internal/rulerequest"
)

// Environment carries the resolved directories, operator label and streams
// for one requests command invocation.
type Environment struct {
	ConfigsDir string
	RulesDir   string
	StateDir   string
	Operator   string
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
}

const usageText = `Usage: aegis-ssh-mcp requests <command> [options]

Commands:
  list
      List pending rule requests with the command and derived rule of each.
  approve <request-id> [--rule <pattern>] [--yes]
      Show what the rule allows and its nearest refusals, then write the rule
      into the host's rule profile.  --rule replaces the derived rule with an
      edited anchored pattern; --yes skips the confirmation prompt.
  deny <request-id>
      Deny a pending request.  The command shape cannot be requested again on
      that host for the denial cooldown (24 hours).
`

// RunCLI runs one requests subcommand and returns the process exit status:
// 0 success, 1 the command did not complete, 2 usage error.
func RunCLI(args []string, env Environment) int {
	env = withDefaults(env)
	if len(args) == 0 {
		_, _ = fmt.Fprint(env.Stderr, usageText)
		return 2
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		_, _ = fmt.Fprint(env.Stdout, usageText)
		return 0
	}
	switch args[0] {
	case "list":
		return runList(args[1:], env)
	case "approve":
		return runApprove(args[1:], env)
	case "deny":
		return runDeny(args[1:], env)
	default:
		_, _ = fmt.Fprintf(env.Stderr, "unknown requests command %q\n\n", args[0])
		_, _ = fmt.Fprint(env.Stderr, usageText)
		return 2
	}
}

func withDefaults(env Environment) Environment {
	if env.Stdin == nil {
		env.Stdin = os.Stdin
	}
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	if strings.TrimSpace(env.Operator) == "" {
		env.Operator = "unknown"
	}
	return env
}

func openStore(env Environment) (*rulerequest.Store, error) {
	path := filepath.Join(env.StateDir, rulerequest.StateFileName)
	store, err := rulerequest.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open rule request state in %s: %w", env.StateDir, err)
	}
	return store, nil
}

func failf(stderr io.Writer, format string, args ...any) int {
	_, _ = fmt.Fprintf(stderr, format, args...)
	return 1
}
