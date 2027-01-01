package main

import (
	"fmt"
	"io"

	"aegis-ssh-mcp/internal/check"
)

// runCheckCommand runs the read-only check subcommand and returns its exit
// status.  It uses the same directory resolution and audit logger setup as the
// server so it can run beside a running gateway inside the published image.
func runCheckCommand(args []string, stdout, stderr io.Writer) int {
	logger, err := newAuditLogger()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "check could not run: failed to configure the audit log: %v\n", err)
		return 2
	}
	return check.RunCLI(args, check.Environment{
		ConfigsDir: resolveDir("AEGIS_CONFIGS_DIR", "configs", "/configs"),
		RulesDir:   resolveDir("AEGIS_RULES_DIR", "rules", "/rules"),
		Logger:     logger,
		Stdout:     stdout,
		Stderr:     stderr,
	})
}
