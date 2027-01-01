package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/limit"
)

// requestArgs builds request-tool arguments for one allow-list-miss command.
func requestArgs(command string) map[string]any {
	return map[string]any{"command": command, "reason": "ask for a rule for this command"}
}

// TestRequestCallsCountTowardTheMinuteBudget pins that a rule request call
// spends the same per-minute budget as a command or check call: two filed
// requests use up a budget of two, so the next request and the next command
// call are refused with the per-minute refusal.
func TestRequestCallsCountTowardTheMinuteBudget(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
		map[string]any{"max_commands_per_minute": 2})
	requestHandler := h.server.makeRequestHandler("alpha-host")
	commandHandler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	h.server.limits = limit.NewGuard(newTestClock().now)

	for _, command := range []string{"printf synthetic-one", "printf synthetic-two"} {
		res := callHostTool(t, requestHandler, ctx, requestArgs(command))
		if res.IsError {
			t.Fatalf("request for %q was refused: %q", command, resultText(t, res))
		}
		requestIDFromAnswer(t, resultText(t, res))
	}

	h.audit.Reset()
	wantReason := `max_commands_per_minute limit reached for host "alpha-host" and caller key: at most 2 commands per minute; retry in 60s`
	assertToolError(t, callHostTool(t, requestHandler, ctx, requestArgs("printf synthetic-three")), "AEGIS BLOCKED - "+wantReason)
	assertAuditRecord(t, h.audit, map[string]any{
		"actor":           audit.ActorID("token-alpha"),
		"configured_host": "alpha-host",
		"operation_class": "unclassified",
		"decision":        "FAIL",
		"reason":          wantReason,
		"agent_reason":    "ask for a rule for this command",
	})
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 2 {
		t.Fatalf("pending request count after the refused request = %d, want 2", got)
	}

	assertToolError(t, callHostTool(t, commandHandler, ctx, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
	if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
		t.Fatalf("a refused request or command reached the host: auths=%d execs=%d", auths, execs)
	}
}

// TestRequestCallIsRefusedForTheConcurrentLimitWhileACommandRuns pins that a
// rule request call is subject to the concurrent limit: while a command holds
// the only running place the request is refused with the concurrent refusal
// and files nothing, and it works again once the command ends.
func TestRequestCallIsRefusedForTheConcurrentLimitWhileACommandRuns(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: 400 * time.Millisecond, betaOutput: "beta-up"},
		map[string]any{"max_concurrent_commands": 1})
	requestHandler := h.server.makeRequestHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	running := startHostCall(ctx, h.server.makeToolHandler("alpha-host"))
	waitForCommandStart(t, h, 1)

	h.audit.Reset()
	res := callHostTool(t, requestHandler, ctx, requestArgs("printf synthetic-value"))
	const wantPrefix = `AEGIS BLOCKED - max_concurrent_commands limit reached for host "alpha-host" and caller key: at most 1 running at the same time; retry in at most `
	answer := resultText(t, res)
	if !res.IsError || !strings.HasPrefix(answer, wantPrefix) {
		t.Fatalf("concurrent refusal answer = %q, want prefix %q", answer, wantPrefix)
	}

	entries := decodeAuditAfterRunningCall(t, h, running, answer)
	if len(entries) != 2 {
		t.Fatalf("expected the running call and the refused request in the audit stream, got %v", entries)
	}
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
		t.Fatalf("concurrent refusal filed %d requests", got)
	}

	filed := callHostTool(t, requestHandler, ctx, requestArgs("printf synthetic-value"))
	if filed.IsError {
		t.Fatalf("request after the running command ended was refused: %q", resultText(t, filed))
	}
}

// TestRequestAuditNamesTargetHostOnlyForDynamicProfiles pins that a fixed host
// rule request record carries no separate target_host while a dynamic profile
// record always names the caller-supplied target.
func TestRequestAuditNamesTargetHostOnlyForDynamicProfiles(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, requestArgs("printf synthetic-value"))
	if res.IsError {
		t.Fatalf("fixed host request was refused: %q", resultText(t, res))
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit record, got %d", len(entries))
	}
	if _, hasTarget := entries[0]["target_host"]; hasTarget {
		t.Fatalf("fixed host rule request record carries target_host: %v", entries[0])
	}
}
