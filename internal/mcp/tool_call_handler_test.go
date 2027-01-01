package mcp

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
)

func assertToolError(t *testing.T, res *mcpsdk.CallToolResult, want string) {
	t.Helper()

	if !res.IsError {
		t.Fatalf("expected an error answer, got %+v", res)
	}
	if got := resultText(t, res); got != want {
		t.Fatalf("answer = %q, want %q", got, want)
	}
}

func assertToolText(t *testing.T, res *mcpsdk.CallToolResult, want string) {
	t.Helper()

	if res.IsError {
		t.Fatalf("expected a plain answer, got error %q", resultText(t, res))
	}
	if got := resultText(t, res); got != want {
		t.Fatalf("answer = %q, want %q", got, want)
	}
}

func assertAuditRecord(t *testing.T, buf interface{ String() string }, want map[string]any) {
	t.Helper()

	entries := decodeAudit(t, buf)
	if len(entries) != 1 {
		t.Fatalf("expected exactly one audit record, got %d: %s", len(entries), buf.String())
	}
	entry := entries[0]
	if id, ok := entry["correlation_id"].(string); !ok || id == "" {
		t.Fatalf("audit record missing correlation_id: %v", entry)
	}
	if ts, ok := entry["timestamp"].(string); !ok || ts == "" {
		t.Fatalf("audit record missing timestamp: %v", entry)
	}
	if _, ok := entry["duration_ms"].(float64); !ok {
		t.Fatalf("audit record missing duration_ms: %v", entry)
	}
	for _, volatile := range []string{"timestamp", "correlation_id", "duration_ms"} {
		delete(entry, volatile)
	}
	if !reflect.DeepEqual(entry, want) {
		t.Fatalf("audit record mismatch:\n got: %#v\nwant: %#v", entry, want)
	}
}

func TestToolCallHandlerPinsEachExit(t *testing.T) {
	t.Run("empty command", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "   ",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "'command' parameter must be a non-empty string")
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          "'command' parameter must be a non-empty string",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("caller not authorized", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-beta", "beta-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, `AEGIS BLOCKED - bearer token is not authorized for host "alpha-host"`)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-beta"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          "bearer token is not authorized for this host",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("host removed", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		handler := h.server.makeToolHandler("alpha-host")
		if err := os.Remove(filepath.Join(h.server.configsDir, "alpha-host.json")); err != nil {
			t.Fatalf("remove config: %v", err)
		}
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
		h.audit.Reset()
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, handler, ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, `host "alpha-host" has been removed from the Aegis registry`)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          "host has been removed from the Aegis registry",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("reason missing", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
		})

		assertToolError(t, res, "AEGIS BLOCKED - "+missingReasonMessage)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          missingReasonMessage,
		})
	})

	t.Run("target refused", func(t *testing.T) {
		h := newDynamicHarness(t, false, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")

		res := callHostTool(t, h.server.makeToolHandler("alpha-dynamic"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "AEGIS BLOCKED - 'host' parameter must be a non-empty string")
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-dynamic",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          "'host' parameter must be a non-empty string",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("parsing error", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		const parseReason = `shell control operator ";" is not allowed - use pipelines only, without redirects or command chaining`

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime; id",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "AEGIS BLOCKED - "+parseReason)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          parseReason,
			"agent_reason":    "check host availability",
		})
	})

	t.Run("rule refusal", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		const ruleReason = "command executable does not match any whitelist pattern in profile test-readonly"

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "printf synthetic-value",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "AEGIS BLOCKED - "+ruleReason)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          ruleReason,
			"agent_reason":    "check host availability",
		})
	})

	t.Run("rule refusal keeps whitelisted executable class", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		const ruleReason = "command does not match any whitelist pattern in profile test-readonly"

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime extra",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "AEGIS BLOCKED - "+ruleReason)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "uptime",
			"decision":        "FAIL",
			"reason":          ruleReason,
			"agent_reason":    "check host availability",
		})
	})

	t.Run("refusal with disguised answer", func(t *testing.T) {
		const fakeAnswer = "bash: printf: synthetic disguise 9f3a"
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
			cfg["stealth_mode"] = true
			cfg["fake_response"] = fakeAnswer
		})
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		const ruleReason = "command executable does not match any whitelist pattern in profile test-readonly"

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "printf synthetic-value",
			"reason":  "check host availability",
		})

		assertToolText(t, res, fakeAnswer)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          ruleReason,
			"agent_reason":    "check host availability",
			"stealth_mode":    true,
		})
	})

	t.Run("cancelled", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{
			alphaOutput: "late response",
			alphaDelay:  time.Second,
			betaOutput:  "beta-up",
		})
		baseCtx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		ctx, cancel := context.WithTimeout(baseCtx, 150*time.Millisecond)
		defer cancel()

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		if !res.IsError {
			t.Fatalf("expected a cancelled call to return an error: %+v", res)
		}
		if text := resultText(t, res); !strings.HasPrefix(text, "SSH execution error: command cancelled:") {
			t.Fatalf("cancelled answer = %q", text)
		}
		if commands := h.alpha.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
			t.Fatalf("unexpected executed commands after cancellation: %v", commands)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "uptime",
			"decision":        "CANCELLED",
			"reason":          "request context cancelled; command aborted",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("connection error", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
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
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
		connReason := fmt.Sprintf(
			"TCP dial 127.0.0.1:%d: dial tcp 127.0.0.1:%d: connect: connection refused",
			port, port,
		)

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "SSH execution error: "+connReason)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "uptime",
			"decision":        "ERROR",
			"reason":          connReason,
			"agent_reason":    "check host availability",
		})
	})

	t.Run("dynamic target not pinned", func(t *testing.T) {
		h := newDynamicHarness(t, false, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")
		const target = "192.0.2.55"
		const reason = `host "192.0.2.55" has no pinned host key (add it to pinned_hosts); refusing to connect`

		res := callHostTool(t, h.server.makeToolHandler("alpha-dynamic"), ctx, map[string]any{
			"host":    target,
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "SSH execution error: "+reason)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-dynamic",
			"operation_class": "uptime",
			"decision":        "ERROR",
			"reason":          reason,
			"agent_reason":    "check host availability",
		})
	})

	t.Run("success", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		writeUptimeArgsProfile(t, h)
		updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
			cfg["log_commands"] = true
		})
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "  uptime    example-arg  ",
			"reason":  "check host availability",
		})

		assertToolText(t, res, "alpha-up")
		commands := h.alpha.executedCommands()
		if len(commands) != 1 || commands[0] != "uptime example-arg" {
			t.Fatalf("executed commands = %v, want the checked normalized command", commands)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "uptime",
			"decision":        "PASS",
			"agent_reason":    "check host availability",
			"command":         "uptime example-arg",
		})
	})
}

func TestToolCallHandlerPinsCheckOrder(t *testing.T) {
	t.Run("empty command comes before caller authorization", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-beta", "beta-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "   ",
			"reason":  "check host availability",
		})

		assertToolError(t, res, "'command' parameter must be a non-empty string")
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-beta"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          "'command' parameter must be a non-empty string",
			"agent_reason":    "check host availability",
		})
	})

	t.Run("caller authorization comes before removed host", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		handler := h.server.makeToolHandler("alpha-host")
		if err := os.Remove(filepath.Join(h.server.configsDir, "alpha-host.json")); err != nil {
			t.Fatalf("remove config: %v", err)
		}
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
		h.audit.Reset()
		ctx := withAccessContext(context.Background(), "token-beta", "beta-host")

		res := callHostTool(t, handler, ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		assertToolError(t, res, `AEGIS BLOCKED - bearer token is not authorized for host "alpha-host"`)
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-beta"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          "bearer token is not authorized for this host",
			"agent_reason":    "check host availability",
		})
	})
}
