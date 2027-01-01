package mcp

import (
	"context"
	"strings"
	"testing"
)

func TestAuditOperationClassDoesNotStoreRefusedExecutableText(t *testing.T) {
	const refusedExecutable = "SYNTHETIC-EXE-KEY-1a2b"

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeToolHandler("alpha-host")

	blocked := callHostTool(t, handler, ctxAlpha, map[string]any{
		"command": refusedExecutable + " foo",
		"reason":  "check host availability",
	})
	if !blocked.IsError {
		t.Fatalf("command with an unlisted executable should be blocked: %+v", blocked)
	}

	logged := h.audit.String()
	if strings.Contains(logged, refusedExecutable) {
		t.Fatalf("audit output carried refused executable text: %s", logged)
	}

	allowed := callHostTool(t, handler, ctxAlpha, map[string]any{
		"command": "uptime",
		"reason":  "check host availability",
	})
	if allowed.IsError {
		t.Fatalf("accepted command should pass: %+v", allowed)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 2 {
		t.Fatalf("expected two audit entries, got %d: %s", len(entries), logged)
	}
	if entries[0]["decision"] != "FAIL" || entries[0]["operation_class"] != "unclassified" {
		t.Fatalf("unexpected refused entry: %v", entries[0])
	}
	if entries[1]["decision"] != "PASS" || entries[1]["operation_class"] != "uptime" {
		t.Fatalf("unexpected accepted entry: %v", entries[1])
	}
}
