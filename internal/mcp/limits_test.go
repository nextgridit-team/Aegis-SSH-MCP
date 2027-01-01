package mcp

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/limit"
)

// testClock is a manually advanced clock so the rolling minute can be tested
// without waiting a real minute.  It is safe for concurrent use.
type testClock struct {
	mu sync.Mutex
	at time.Time
}

func newTestClock() *testClock {
	return &testClock{at: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// set moves the clock to at, including backwards, so an end can be tested
// with a clock that is set back.
func (c *testClock) set(at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = at
}

// newLimitHarness builds the isolation harness, sets the given fields on the
// alpha-host config, reloads and clears the audit buffer.
func newLimitHarness(t *testing.T, opts harnessOptions, fields map[string]any) *isolationHarness {
	t.Helper()

	h := newIsolationHarness(t, opts)
	if len(fields) > 0 {
		updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
			for name, value := range fields {
				cfg[name] = value
			}
		})
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
	}
	h.audit.Reset()
	return h
}

func uptimeArgs() map[string]any {
	return map[string]any{"command": "uptime", "reason": "check host availability"}
}

// startHostCall runs one host tool call on its own goroutine, because the
// test goroutine keeps driving the gateway while the command runs.
func startHostCall(ctx context.Context, handler mcpserver.ToolHandlerFunc) <-chan *mcpsdk.CallToolResult {
	results := make(chan *mcpsdk.CallToolResult, 1)
	go func() {
		req := mcpsdk.CallToolRequest{}
		req.Params.Arguments = uptimeArgs()
		res, err := handler(ctx, req)
		if err != nil {
			res = mcpsdk.NewToolResultError("transport error: " + err.Error())
		}
		results <- res
	}()
	return results
}

func waitForCommandStart(t *testing.T, h *isolationHarness, want int) {
	t.Helper()

	deadline := time.Now().Add(3 * time.Second)
	for {
		_, execs := h.alpha.counters()
		if execs >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("host never received command %d; execs=%d", want, execs)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitForResult(t *testing.T, results <-chan *mcpsdk.CallToolResult) *mcpsdk.CallToolResult {
	t.Helper()

	select {
	case res := <-results:
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("running command did not finish")
		return nil
	}
}

func TestCommandLimitRefusesOverTheMinuteBudget(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
		map[string]any{"max_commands_per_minute": 2})
	clock := newTestClock()
	h.server.limits = limit.NewGuard(clock.now)
	handler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")

	const ruleReason = "command executable does not match any whitelist pattern in profile test-readonly"
	refusedArgs := map[string]any{"command": "printf synthetic-value", "reason": "check host availability"}
	assertToolError(t, callHostTool(t, handler, ctx, refusedArgs), "AEGIS BLOCKED - "+ruleReason)

	h.audit.Reset()
	start := time.Now()
	res := callHostTool(t, handler, ctx, uptimeArgs())
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("call over the limit waited %s instead of refusing at once", elapsed)
	}

	wantReason := fmt.Sprintf(
		`%s limit reached for host "alpha-host" and caller key: at most 2 commands per minute; retry in 60s`,
		limit.PerMinute,
	)
	assertToolError(t, res, "AEGIS BLOCKED - "+wantReason)
	assertAuditRecord(t, h.audit, map[string]any{
		"actor":           audit.ActorID("token-alpha"),
		"configured_host": "alpha-host",
		"operation_class": "unclassified",
		"decision":        "FAIL",
		"reason":          wantReason,
		"agent_reason":    "check host availability",
	})

	if commands := h.alpha.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
		t.Fatalf("host received %v, want only the accepted command", commands)
	}

	clock.advance(59 * time.Second)
	wantSecond := fmt.Sprintf(
		`%s limit reached for host "alpha-host" and caller key: at most 2 commands per minute; retry in 1s`,
		limit.PerMinute,
	)
	assertToolError(t, callHostTool(t, handler, ctx, uptimeArgs()), "AEGIS BLOCKED - "+wantSecond)

	clock.advance(time.Second)
	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")
}

func TestConcurrentCommandLimitRefusesAtOnceAndFreesThePlace(t *testing.T) {
	delay := 400 * time.Millisecond
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: delay, betaOutput: "beta-up"},
		map[string]any{"max_concurrent_commands": 1})
	handler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	running := startHostCall(ctx, handler)
	waitForCommandStart(t, h, 1)

	h.audit.Reset()
	start := time.Now()
	res := callHostTool(t, handler, ctx, uptimeArgs())
	if elapsed := time.Since(start); elapsed > delay/2 {
		t.Fatalf("call over the running limit waited %s instead of refusing at once", elapsed)
	}
	const wantPrefix = `AEGIS BLOCKED - max_concurrent_commands limit reached for host "alpha-host" and caller key: at most 1 running at the same time; retry in at most `
	answer := resultText(t, res)
	if !res.IsError || !strings.HasPrefix(answer, wantPrefix) {
		t.Fatalf("concurrent refusal answer = %q, want prefix %q", answer, wantPrefix)
	}
	entries := decodeAuditAfterRunningCall(t, h, running, answer)
	if len(entries) != 2 {
		t.Fatalf("expected the running call and the refused call in the audit stream, got %v", entries)
	}

	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")
}

// decodeAuditAfterRunningCall waits for the command that was running on
// another goroutine and then reads the audit buffer, so the buffer is not read
// while that call's record is still being written.  It returns the audit
// entries and fails when the refusal record does not carry the answer text as
// its reason.
func decodeAuditAfterRunningCall(t *testing.T, h *isolationHarness, running <-chan *mcpsdk.CallToolResult, refusalAnswer string) []map[string]any {
	t.Helper()

	assertToolText(t, waitForResult(t, running), "alpha-up")

	entries := decodeAudit(t, h.audit)
	refusal := map[string]any(nil)
	for _, entry := range entries {
		if entry["decision"] == "FAIL" {
			refusal = entry
		}
	}
	wantReason := strings.TrimPrefix(refusalAnswer, "AEGIS BLOCKED - ")
	if refusal == nil || refusal["reason"] != wantReason {
		t.Fatalf("refusal audit record = %v, want reason %q in %v", refusal, wantReason, entries)
	}
	return entries
}

func TestEveryExitReleasesTheRunningPlace(t *testing.T) {
	ctxFor := func() context.Context {
		return withAccessContext(context.Background(), "token-alpha", "alpha-host")
	}
	notLimitRefusal := func(t *testing.T, res *mcpsdk.CallToolResult) {
		t.Helper()
		if strings.Contains(resultText(t, res), "limit reached") {
			t.Fatalf("the running place was not released: %q", resultText(t, res))
		}
	}

	t.Run("success", func(t *testing.T) {
		h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
			map[string]any{"max_concurrent_commands": 1})
		handler := h.server.makeToolHandler("alpha-host")

		assertToolText(t, callHostTool(t, handler, ctxFor(), uptimeArgs()), "alpha-up")
		assertToolText(t, callHostTool(t, handler, ctxFor(), uptimeArgs()), "alpha-up")
	})

	t.Run("rule refusal", func(t *testing.T) {
		h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
			map[string]any{"max_concurrent_commands": 1})
		handler := h.server.makeToolHandler("alpha-host")

		refusedArgs := map[string]any{"command": "printf synthetic-value", "reason": "check host availability"}
		if res := callHostTool(t, handler, ctxFor(), refusedArgs); !res.IsError {
			t.Fatalf("command should have been refused: %+v", res)
		}
		assertToolText(t, callHostTool(t, handler, ctxFor(), uptimeArgs()), "alpha-up")
	})

	t.Run("connection error", func(t *testing.T) {
		h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
			map[string]any{"max_concurrent_commands": 1})
		_, portText, err := net.SplitHostPort(freeLoopbackAddr(t))
		if err != nil {
			t.Fatalf("split closed address: %v", err)
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			t.Fatalf("parse closed port: %v", err)
		}
		updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
			cfg["ssh_port"] = port
		})
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
		handler := h.server.makeToolHandler("alpha-host")

		first := callHostTool(t, handler, ctxFor(), uptimeArgs())
		if !first.IsError || !strings.Contains(resultText(t, first), "connection refused") {
			t.Fatalf("expected a connection error, got %q", resultText(t, first))
		}
		notLimitRefusal(t, callHostTool(t, handler, ctxFor(), uptimeArgs()))
	})

	t.Run("cancelled", func(t *testing.T) {
		h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: 800 * time.Millisecond, betaOutput: "beta-up"},
			map[string]any{"max_concurrent_commands": 1})
		handler := h.server.makeToolHandler("alpha-host")

		ctx, cancel := context.WithTimeout(ctxFor(), 150*time.Millisecond)
		defer cancel()
		if res := callHostTool(t, handler, ctx, uptimeArgs()); !res.IsError {
			t.Fatalf("cancelled call should return an error: %+v", res)
		}
		notLimitRefusal(t, callHostTool(t, handler, ctxFor(), uptimeArgs()))
	})

	t.Run("command time limit", func(t *testing.T) {
		h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: 3 * time.Second, betaOutput: "beta-up"},
			map[string]any{"max_concurrent_commands": 1, "command_timeout_seconds": 1})
		handler := h.server.makeToolHandler("alpha-host")

		first := callHostTool(t, handler, ctxFor(), uptimeArgs())
		if !first.IsError || !strings.Contains(resultText(t, first), "command timed out") {
			t.Fatalf("expected a time limit error, got %q", resultText(t, first))
		}
		notLimitRefusal(t, callHostTool(t, handler, ctxFor(), uptimeArgs()))
	})
}

func TestConfigReloadKeepsTheMinuteCount(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
		map[string]any{"max_commands_per_minute": 2})
	clock := newTestClock()
	h.server.limits = limit.NewGuard(clock.now)
	handler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["max_commands_per_minute"] = 2
		cfg["log_commands"] = true
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}

	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")

	h.audit.Reset()
	wantReason := `max_commands_per_minute limit reached for host "alpha-host" and caller key: at most 2 commands per minute; retry in 60s`
	assertToolError(t, callHostTool(t, handler, ctx, uptimeArgs()), "AEGIS BLOCKED - "+wantReason)
	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 || entries[0]["reason"] != wantReason {
		t.Fatalf("reload reset the minute count: %v", entries)
	}
}

func TestConfigReloadKeepsARunningCommandAndItsPlace(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", alphaDelay: 300 * time.Millisecond, betaOutput: "beta-up"},
		map[string]any{"max_concurrent_commands": 1})
	handler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	running := startHostCall(ctx, handler)
	waitForCommandStart(t, h, 1)

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["max_concurrent_commands"] = 1
		cfg["log_commands"] = true
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}

	res := callHostTool(t, handler, ctx, uptimeArgs())
	if !res.IsError || !strings.Contains(resultText(t, res), limit.Concurrent+" limit reached") {
		t.Fatalf("the running place did not survive the reload: %q", resultText(t, res))
	}

	assertToolText(t, waitForResult(t, running), "alpha-up")
	assertToolText(t, callHostTool(t, handler, ctx, uptimeArgs()), "alpha-up")
}

func TestUnknownCallersAndHostsDoNotGrowLimitState(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	if got := h.server.limits.Tracked(); got != 0 {
		t.Fatalf("a fresh server tracks %d host and caller pairs, want 0", got)
	}
	alphaHandler := h.server.makeToolHandler("alpha-host")

	for i := 0; i < 100; i++ {
		crossCtx := withAccessContext(context.Background(), fmt.Sprintf("wrong-token-%d", i), "beta-host")
		res := callHostTool(t, alphaHandler, crossCtx, uptimeArgs())
		if !res.IsError || !strings.Contains(resultText(t, res), "not authorized") {
			t.Fatalf("caller %d was not refused for authorization: %q", i, resultText(t, res))
		}

		ghostAlias := fmt.Sprintf("ghost-host-%d", i)
		ghostCtx := withAccessContext(context.Background(), "token-alpha", ghostAlias)
		res = callHostTool(t, h.server.makeToolHandler(ghostAlias), ghostCtx, uptimeArgs())
		if !res.IsError || !strings.Contains(resultText(t, res), "has been removed") {
			t.Fatalf("unknown host %q was not refused: %q", ghostAlias, resultText(t, res))
		}
	}

	for i := 0; i < 100; i++ {
		req := httptest.NewRequestWithContext(context.Background(), "GET", "https://aegis.local/mcp/alpha-host/sse", nil)
		req.Header.Set("Authorization", "Bearer "+fmt.Sprintf("wrong-token-%d", i))
		if _, err := h.server.authenticateSSERequest(req, "alpha-host"); err == nil {
			t.Fatalf("unknown bearer token %d was accepted", i)
		}
	}

	if got := h.server.limits.Tracked(); got != 0 {
		t.Fatalf("refused callers and hosts grew the limit state to %d pairs", got)
	}

	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	assertToolText(t, callHostTool(t, alphaHandler, ctx, uptimeArgs()), "alpha-up")
	if got := h.server.limits.Tracked(); got != 1 {
		t.Fatalf("one authorized call tracks %d pairs, want 1", got)
	}
}

func TestCommandLimitsAreCountedPerCallerKeyAndPerHost(t *testing.T) {
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
		map[string]any{"max_commands_per_minute": 1, "api_keys": []string{"token-alpha", "token-alpha-second"}})
	alphaHandler := h.server.makeToolHandler("alpha-host")
	betaHandler := h.server.makeToolHandler("beta-host")
	firstKey := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	secondKey := withAccessContext(context.Background(), "token-alpha-second", "alpha-host")
	betaKey := withAccessContext(context.Background(), "token-beta", "beta-host")

	assertToolText(t, callHostTool(t, alphaHandler, firstKey, uptimeArgs()), "alpha-up")
	if res := callHostTool(t, alphaHandler, firstKey, uptimeArgs()); !strings.Contains(resultText(t, res), limit.PerMinute+" limit reached") {
		t.Fatalf("second call with the same key was not refused: %q", resultText(t, res))
	}
	assertToolText(t, callHostTool(t, alphaHandler, secondKey, uptimeArgs()), "alpha-up")
	assertToolText(t, callHostTool(t, betaHandler, betaKey, uptimeArgs()), "beta-up")
}
