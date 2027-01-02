package ruleadmin

import (
	"fmt"
	"io"
	"time"

	"aegis-ssh-mcp/internal/rulerequest"
)

// runList prints the pending requests and active denial cooldowns.
func runList(args []string, env Environment) int {
	if len(args) != 0 {
		_, _ = fmt.Fprintln(env.Stderr, "usage: aegis-ssh-mcp requests list")
		return 2
	}
	store, err := openStore(env)
	if err != nil {
		return failf(env.Stderr, "requests list could not run: %v\n", err)
	}
	requests, err := store.List()
	if err != nil {
		return failf(env.Stderr, "requests list could not read the state file: %v\n", err)
	}
	denials, err := store.ActiveDenials()
	if err != nil {
		return failf(env.Stderr, "requests list could not read the state file: %v\n", err)
	}

	writeRequestList(env.Stdout, requests)
	writeDenialList(env.Stdout, denials)
	return 0
}

func writeRequestList(w io.Writer, requests []rulerequest.Request) {
	if len(requests) == 0 {
		_, _ = fmt.Fprintln(w, "No pending rule requests.")
		return
	}
	_, _ = fmt.Fprintf(w, "Pending rule requests: %d\n", len(requests))
	for _, request := range requests {
		_, _ = fmt.Fprintf(w, "\nRequest %s\n", request.ID)
		_, _ = fmt.Fprintf(w, "  Host:         %s\n", displayText(request.Host))
		if request.TargetHost != "" {
			_, _ = fmt.Fprintf(w, "  Target host:  %s\n", displayText(request.TargetHost))
		}
		_, _ = fmt.Fprintf(w, "  Command:      %s\n", displayText(request.Command))
		_, _ = fmt.Fprintf(w, "  Derived rule: %s\n", displayText(request.Rule))
		_, _ = fmt.Fprintf(w, "  Filed:        %s\n", formatTime(request.CreatedAt))
	}
}

func writeDenialList(w io.Writer, denials []rulerequest.Denial) {
	if len(denials) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w, "\nActive denial cooldowns: %d\n", len(denials))
	for _, denial := range denials {
		_, _ = fmt.Fprintf(w, "  Host:    %s\n", displayText(denial.Host))
		if denial.TargetHost != "" {
			_, _ = fmt.Fprintf(w, "  Target:  %s\n", displayText(denial.TargetHost))
		}
		_, _ = fmt.Fprintf(w, "  Command: %s\n", displayText(denial.Command))
		_, _ = fmt.Fprintf(w, "  Rule:    %s\n", displayText(denial.Rule))
		_, _ = fmt.Fprintf(w, "  Request: %s\n", denial.RequestID)
		_, _ = fmt.Fprintf(w, "  Until:   %s\n", formatTime(denial.ExpiresAt))
	}
}

func formatTime(value time.Time) string {
	return value.UTC().Format(time.RFC3339)
}
