package mcp

import (
	"fmt"

	"aegis-ssh-mcp/internal/rules"
)

// looseRuleSummary builds the one-line startup warning for rule profiles that
// allow more than they probably should.  It carries only a count and the
// command that lists the details, and an empty finding list prints nothing.
func looseRuleSummary(findings []rules.LooseRule) string {
	if len(findings) == 0 {
		return ""
	}
	return fmt.Sprintf(
		"[AEGIS] Rule check: %d loose-rule warning(s) in the loaded rule profiles; run \"aegis-ssh-mcp check\" for details.\n",
		len(findings),
	)
}
