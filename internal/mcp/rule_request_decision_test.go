package mcp

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/rulerequest"
)

func TestDeniedShapeIsRefusedForTheCooldown(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeRequestHandler("alpha-host")
	args := map[string]any{
		"command": "uptime extra",
		"reason":  "ask for a rule for this command",
	}

	first := callHostTool(t, handler, ctx, args)
	firstID := requestIDFromAnswer(t, resultText(t, first))
	if _, err := h.server.ruleRequests.Deny(firstID, "alice"); err != nil {
		t.Fatalf("deny request: %v", err)
	}
	h.audit.Reset()

	res := callHostTool(t, handler, ctx, args)
	assertToolError(t, res, "AEGIS BLOCKED - a rule request for this command was denied and cannot be filed again until the denial cooldown ends")
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
		t.Fatalf("denied shape was filed again: %d pending", got)
	}
	assertAuditRecord(t, h.audit, map[string]any{
		"actor":           audit.ActorID("token-alpha"),
		"configured_host": "alpha-host",
		"operation_class": "uptime",
		"decision":        "FAIL",
		"reason":          "rule request for this command was denied; requests for it are refused until the denial cooldown ends",
		"agent_reason":    "ask for a rule for this command",
	})

	// A different command is still requestable.
	other := callHostTool(t, handler, ctx, map[string]any{
		"command": "uptime other",
		"reason":  "ask for a rule for another command",
	})
	if other.IsError {
		t.Fatalf("different command refused after denial: %q", resultText(t, other))
	}
	requestIDFromAnswer(t, resultText(t, other))
}

func TestRuleDecisionRecordsReachTheAuditLog(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	go h.server.runWatcher()
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeRequestHandler("alpha-host")
	statePath := filepath.Join(h.server.ruleRequestStateDir, rulerequest.StateFileName)
	cliStore, err := rulerequest.Open(statePath)
	if err != nil {
		t.Fatalf("open shared store: %v", err)
	}

	first := callHostTool(t, handler, ctx, map[string]any{
		"command": "uptime extra",
		"reason":  "ask for a rule for this command",
	})
	firstID := requestIDFromAnswer(t, resultText(t, first))
	h.audit.Reset()
	if _, err := cliStore.Deny(firstID, "alice"); err != nil {
		t.Fatalf("deny through shared store: %v", err)
	}

	waitForAuditRecord(t, h.audit, func(entry map[string]any) bool {
		return entry["actor"] == "operator:alice" && entry["request_id"] == firstID
	})
	entries := recordsForRequest(t, h.audit, firstID, "rule_request_denial")
	if len(entries) != 1 {
		t.Fatalf("expected one denial audit record, got %d: %+v", len(entries), entries)
	}
	denied := entries[0]
	for field, want := range map[string]any{
		"actor":             "operator:alice",
		"configured_host":   "alpha-host",
		"operation_class":   "rule_request_denial",
		"decision":          "FAIL",
		"rule_decision":     "denied",
		"request_id":        firstID,
		"requested_command": "uptime extra",
		"derived_rule":      "^uptime extra$",
	} {
		if denied[field] != want {
			t.Errorf("denial record field %s = %v, want %v", field, denied[field], want)
		}
	}
	if _, present := denied["correlation_id"]; present {
		t.Error("denial record carries a correlation_id")
	}
	if _, present := denied["approved_rule"]; present {
		t.Error("denial record carries an approved_rule")
	}

	// The decision was acknowledged, so a second flush adds nothing.
	h.server.flushRuleRequestDecisions()
	if got := len(recordsForRequest(t, h.audit, firstID, "rule_request_denial")); got != 1 {
		t.Fatalf("decision was written %d times, want once", got)
	}

	// An approval with an edited rule carries both rules.
	second := callHostTool(t, handler, ctx, map[string]any{
		"command": "uptime second",
		"reason":  "ask for a rule for this command",
	})
	secondID := requestIDFromAnswer(t, resultText(t, second))
	h.audit.Reset()
	edited := `^uptime( extra)?$`
	if _, err := cliStore.Approve(secondID, "bob", edited); err != nil {
		t.Fatalf("approve through shared store: %v", err)
	}
	h.server.flushRuleRequestDecisions()
	approved := recordsForRequest(t, h.audit, secondID, "rule_request_approval")
	if len(approved) != 1 {
		t.Fatalf("expected one approval audit record, got %d: %+v", len(approved), approved)
	}
	record := approved[0]
	for field, want := range map[string]any{
		"actor":             "operator:bob",
		"configured_host":   "alpha-host",
		"operation_class":   "rule_request_approval",
		"decision":          "PASS",
		"rule_decision":     "approved",
		"request_id":        secondID,
		"requested_command": "uptime second",
		"derived_rule":      "^uptime second$",
		"approved_rule":     edited,
	} {
		if record[field] != want {
			t.Errorf("approval record field %s = %v, want %v", field, record[field], want)
		}
	}
}

func waitForAuditRecord(t *testing.T, buf interface{ String() string }, matches func(map[string]any) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, entry := range decodeAudit(t, buf) {
			if matches(entry) {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected audit record did not appear; log:\n%s", buf.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func recordsForRequest(t *testing.T, buf interface{ String() string }, requestID, operationClass string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, entry := range decodeAudit(t, buf) {
		if entry["request_id"] == requestID && entry["operation_class"] == operationClass {
			out = append(out, entry)
		}
	}
	return out
}
