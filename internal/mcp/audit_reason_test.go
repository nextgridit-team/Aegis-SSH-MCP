package mcp

import (
	"context"
	"strings"
	"testing"
)

func TestAuditFailureReasonsOmitRejectedPipelineText(t *testing.T) {
	const (
		optionSecret = "SYNTHETIC-OPTION-SECRET-5c8e"
		filterSecret = "SYNTHETIC-FILTER-SECRET-2b71"
	)
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeToolHandler("alpha-host")

	commands := []string{
		"uptime | grep --" + optionSecret,
		"uptime | " + filterSecret,
	}
	for _, cmd := range commands {
		res := callHostTool(t, handler, ctxAlpha, map[string]any{
			"command": cmd,
			"reason":  "check host availability",
		})
		if !res.IsError {
			t.Fatalf("command %q should be blocked: %+v", cmd, res)
		}
	}

	logged := h.audit.String()
	for _, secret := range []string{optionSecret, filterSecret} {
		if strings.Contains(logged, secret) {
			t.Fatalf("audit output leaked rejected command text: %s", logged)
		}
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != len(commands) {
		t.Fatalf("expected %d audit entries, got %d: %s", len(commands), len(entries), logged)
	}
	wantReasons := []string{
		"pipeline segment 2 option at argument 1 is not allowed for grep pipeline filters",
		"pipeline segment 2 executable is not an allowed pipeline filter",
	}
	for i, want := range wantReasons {
		if entries[i]["decision"] != "FAIL" {
			t.Fatalf("entry %d decision = %v, want FAIL", i, entries[i]["decision"])
		}
		if entries[i]["reason"] != want {
			t.Fatalf("entry %d reason = %v, want %q", i, entries[i]["reason"], want)
		}
	}
}
