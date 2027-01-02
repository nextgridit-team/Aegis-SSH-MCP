package main

import (
	"io"
	"os"
	"os/user"

	"aegis-ssh-mcp/internal/ruleadmin"
	"aegis-ssh-mcp/internal/rulerequest"
)

// runRequestsCommand runs the operator's rule request command with the same
// directory resolution the server uses, so it can run beside a gateway and,
// with a writable rules and state directory, decide its pending requests.
func runRequestsCommand(args []string, stdout, stderr io.Writer) int {
	configsDir := resolveDir("AEGIS_CONFIGS_DIR", "configs", "/configs")
	rulesDir := resolveDir("AEGIS_RULES_DIR", "rules", "/rules")
	return ruleadmin.RunCLI(args, ruleadmin.Environment{
		ConfigsDir: configsDir,
		RulesDir:   rulesDir,
		StateDir:   rulerequest.ResolveStateDir(configsDir),
		Operator:   operatorLabel(),
		Stdin:      os.Stdin,
		Stdout:     stdout,
		Stderr:     stderr,
	})
}

// operatorLabel names the deciding operator from the local OS account, the
// same account whose files the command already reads and writes.
func operatorLabel() string {
	if current, err := user.Current(); err == nil && rulerequest.ValidateOperator(current.Username) == nil {
		return current.Username
	}
	for _, value := range []string{os.Getenv("USER"), os.Getenv("LOGNAME")} {
		if rulerequest.ValidateOperator(value) == nil {
			return value
		}
	}
	return "unknown"
}
