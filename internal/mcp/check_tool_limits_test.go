package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/limit"
)

// assertAllowedCheck requires the answer a check gives when every check
// accepts the command on the alpha host.
func assertAllowedCheck(t *testing.T, res *mcpsdk.CallToolResult) {
	t.Helper()

	assertToolText(t, res,
		`AEGIS ALLOWED - the command would be allowed on host "alpha-host"; nothing was executed and a real call is checked again before it runs`)
}

// TestCheckCallsCountTowardTheMinuteBudget pins that a check call spends the
// same per-minute budget as a command call: two allowed checks use up a budget
// of two, so both the next check and the next command call are refused with
// the per-minute refusal.
func TestCheckCallsCountTowardTheMinuteBudget(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
		map[string]any{"max_commands_per_minute": 2})
	checkHandler := h.server.makeCheckHandler("alpha-host")
	commandHandler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	h.server.limits = limit.NewGuard(newTestClock().now)

	assertAllowedCheck(t, callHostTool(t, checkHandler, ctx, uptimeArgs()))
	assertAllowedCheck(t, callHostTool(t, checkHandler, ctx, uptimeArgs()))

	h.audit.Reset()
	wantReason := `max_commands_per_minute limit reached for host "alpha-host" and caller key: at most 2 commands per minute; retry in 60s`
	assertToolError(t, callHostTool(t, checkHandler, ctx, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
	assertAuditRecord(t, h.audit, map[string]any{
		"actor":           audit.ActorID("token-alpha"),
		"configured_host": "alpha-host",
		"operation_class": "unclassified",
		"decision":        "FAIL",
		"check":           true,
		"reason":          wantReason,
		"agent_reason":    "check host availability",
	})

	assertToolError(t, callHostTool(t, commandHandler, ctx, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
	if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
		t.Fatalf("an allowed check or a refused call reached the host: auths=%d execs=%d", auths, execs)
	}
}

// TestCheckCallIsRefusedForTheConcurrentLimitWhileACommandRuns pins that a
// check call is subject to the concurrent limit: while a command holds the
// only running place the check is refused with the concurrent refusal and
// recorded with `check: true`, and it is allowed again once the command ends.
func TestCheckCallIsRefusedForTheConcurrentLimitWhileACommandRuns(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: 400 * time.Millisecond, betaOutput: "beta-up"},
		map[string]any{"max_concurrent_commands": 1})
	checkHandler := h.server.makeCheckHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	running := startHostCall(ctx, h.server.makeToolHandler("alpha-host"))
	waitForCommandStart(t, h, 1)

	h.audit.Reset()
	res := callHostTool(t, checkHandler, ctx, uptimeArgs())
	const wantPrefix = `AEGIS BLOCKED - max_concurrent_commands limit reached for host "alpha-host" and caller key: at most 1 running at the same time; retry in at most `
	answer := resultText(t, res)
	if !res.IsError || !strings.HasPrefix(answer, wantPrefix) {
		t.Fatalf("concurrent refusal answer = %q, want prefix %q", answer, wantPrefix)
	}

	entries := decodeAuditAfterRunningCall(t, h, running, answer)
	if len(entries) != 2 {
		t.Fatalf("expected the running call and the refused check in the audit stream, got %v", entries)
	}
	assertRefusedCheckRecord(t, entries)

	assertAllowedCheck(t, callHostTool(t, checkHandler, ctx, uptimeArgs()))
	if _, execs := h.alpha.counters(); execs != 1 {
		t.Fatalf("host received %d commands, want only the running one", execs)
	}
}

// assertRefusedCheckRecord requires the single FAIL record of the audit
// entries to be the refused check: marked `check: true`, operation class
// `unclassified` and the refusal text as its reason.
func assertRefusedCheckRecord(t *testing.T, entries []map[string]any) {
	t.Helper()

	for _, entry := range entries {
		if entry["decision"] != "FAIL" {
			continue
		}
		if entry["check"] != true {
			t.Fatalf("refused check audit record is not marked check: %v", entry)
		}
		if entry["operation_class"] != "unclassified" {
			t.Fatalf("refused check audit record operation class = %v, want unclassified", entry["operation_class"])
		}
		return
	}
	t.Fatalf("no refusal audit record among %v", entries)
}
