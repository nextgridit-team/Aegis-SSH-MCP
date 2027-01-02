package ruleadmin

import (
	"fmt"

	"aegis-ssh-mcp/internal/rulerequest"
)

// runDeny denies one pending rule request and remembers the denied command
// shape for the denial cooldown.
func runDeny(args []string, env Environment) int {
	if len(args) != 1 || args[0] == "" {
		_, _ = fmt.Fprintln(env.Stderr, "usage: aegis-ssh-mcp requests deny <request-id>")
		return 2
	}
	store, err := openStore(env)
	if err != nil {
		return failf(env.Stderr, "requests deny could not run: %v\n", err)
	}
	decision, err := store.Deny(args[0], env.Operator)
	if err != nil {
		return failf(env.Stderr, "denial refused: %v\n", err)
	}
	expiresAt := decision.DecidedAt.Add(rulerequest.DenialCooldown)
	_, _ = fmt.Fprintf(
		env.Stdout,
		"Denied request %s on host %s: %q cannot be requested again until %s (the denial cooldown).\n",
		decision.RequestID, displayText(decision.Host), displayText(decision.RequestedCommand), formatTime(expiresAt),
	)
	return 0
}
