package mcp

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
)

var (
	correlationIDPattern      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	requestIDTextLinePattern  = regexp.MustCompile("\n\\[request id: ([0-9a-f]{32})\\]$")
	requestIDTextLineFragment = "[request id: "

	// requestToolFiledAnswerPattern pins the complete answer text of a
	// request tool call on a protocol version before 2025-06-18: the filed
	// line names the pending request's ID and the fallback line names the
	// call's correlation ID under its own wording, so the two identifiers
	// cannot be confused.
	requestToolFiledAnswerPattern = regexp.MustCompile(`^AEGIS REQUEST FILED - request id: ([0-9a-f]{32})\n\[correlation id: ([0-9a-f]{32})\]$`)
)

func answerCorrelationID(t *testing.T, res *mcpsdk.CallToolResult) string {
	t.Helper()

	content, ok := res.StructuredContent.(map[string]any)
	if !ok {
		t.Fatalf("tool answer has no structured content object: %+v", res.StructuredContent)
	}
	id, ok := content["correlation_id"].(string)
	if !ok || id == "" {
		t.Fatalf("tool answer structured content has no correlation_id: %v", content)
	}
	if !correlationIDPattern.MatchString(id) {
		t.Fatalf("correlation_id %q is not a random 128-bit hex value", id)
	}
	return id
}

func lastAuditCorrelationID(t *testing.T, auditLog interface{ String() string }) string {
	t.Helper()

	entries := decodeAudit(t, auditLog)
	if len(entries) == 0 {
		t.Fatal("expected at least one audit record")
	}
	id, ok := entries[len(entries)-1]["correlation_id"].(string)
	if !ok || id == "" {
		t.Fatalf("audit record has no correlation_id: %v", entries[len(entries)-1])
	}
	return id
}

func splitRequestIDTextLine(text string) (body, id string, found bool) {
	match := requestIDTextLinePattern.FindStringSubmatchIndex(text)
	if match == nil {
		return text, "", false
	}
	return text[:match[0]], text[match[2]:match[3]], true
}

func contextWithProtocolVersion(
	base context.Context,
	t *testing.T,
	srv *AegisServer,
	version string,
) context.Context {
	t.Helper()

	session := mcpserver.NewInProcessSession("request-id-"+version, nil)
	ctx := srv.mcpSrv.WithContext(base, session)
	request := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"request-id-test","version":"1"}}}`)
	response := srv.mcpSrv.HandleMessage(ctx, request)
	result := responseResult(t, decodeJSONRPCMessage(t, response))
	if result["protocolVersion"] != version {
		t.Fatalf("negotiated protocol version = %v, want %q", result["protocolVersion"], version)
	}
	if session.ProtocolVersion() != version {
		t.Fatalf("session protocol version = %q, want %q", session.ProtocolVersion(), version)
	}
	return ctx
}

func TestEveryToolAnswerCarriesCorrelationID(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		if id := answerCorrelationID(t, res); id != lastAuditCorrelationID(t, h.audit) {
			t.Fatalf("answer correlation_id %q does not match the audit record", id)
		}
		if strings.Contains(resultText(t, res), requestIDTextLineFragment) {
			t.Fatalf("structured-content client got a text request ID line: %q", resultText(t, res))
		}
	})

	t.Run("rule refusal", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "printf synthetic-value",
			"reason":  "check host availability",
		})

		if id := answerCorrelationID(t, res); id != lastAuditCorrelationID(t, h.audit) {
			t.Fatalf("answer correlation_id %q does not match the audit record", id)
		}
	})

	t.Run("disguised refusal", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
			cfg["stealth_mode"] = true
			cfg["fake_response"] = "bash: synthetic disguise 9f3a"
		})
		if err := h.server.syncConfigs(); err != nil {
			t.Fatalf("resync configs: %v", err)
		}
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "printf synthetic-value",
			"reason":  "check host availability",
		})

		if id := answerCorrelationID(t, res); id != lastAuditCorrelationID(t, h.audit) {
			t.Fatalf("answer correlation_id %q does not match the audit record", id)
		}
	})

	t.Run("failed execution", func(t *testing.T) {
		h := newDynamicHarness(t, false, "dynamic-up")
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")

		res := callHostTool(t, h.server.makeToolHandler("alpha-dynamic"), ctx, map[string]any{
			"host":    "192.0.2.55",
			"command": "uptime",
			"reason":  "check host availability",
		})

		if !res.IsError {
			t.Fatalf("expected a failed execution answer, got %+v", res)
		}
		if id := answerCorrelationID(t, res); id != lastAuditCorrelationID(t, h.audit) {
			t.Fatalf("answer correlation_id %q does not match the audit record", id)
		}
	})

	t.Run("refused before parsing", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
		})

		if id := answerCorrelationID(t, res); id != lastAuditCorrelationID(t, h.audit) {
			t.Fatalf("answer correlation_id %q does not match the audit record", id)
		}
	})
}

func TestCorrelationIDIsRandomAndIndependentOfRequest(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	handler := h.server.makeToolHandler("alpha-host")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	args := map[string]any{"command": "uptime", "reason": "check host availability"}

	first := answerCorrelationID(t, callHostTool(t, handler, ctx, args))
	second := answerCorrelationID(t, callHostTool(t, handler, ctx, args))

	if first == second {
		t.Fatalf("two calls received the same correlation_id %q", first)
	}
	for _, id := range []string{first, second} {
		for _, secret := range []string{"alpha", "token", "uptime"} {
			if strings.Contains(strings.ToLower(id), secret) {
				t.Fatalf("correlation_id %q leaks request detail %q", id, secret)
			}
		}
	}
}

func TestRequestIDTextLineFollowsProtocolVersion(t *testing.T) {
	cases := []struct {
		name         string
		version      string
		wantTextLine bool
	}{
		{name: "2024-11-05 predates structured content", version: "2024-11-05", wantTextLine: true},
		{name: "2025-03-26 predates structured content", version: "2025-03-26", wantTextLine: true},
		{name: "2025-06-18 reads structured content", version: "2025-06-18", wantTextLine: false},
		{name: "2025-11-25 reads structured content", version: "2025-11-25", wantTextLine: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
			base := withAccessContext(context.Background(), "token-alpha", "alpha-host")
			ctx := contextWithProtocolVersion(base, t, h.server, tc.version)

			res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{
				"command": "uptime",
				"reason":  "check host availability",
			})

			id := answerCorrelationID(t, res)
			if id != lastAuditCorrelationID(t, h.audit) {
				t.Fatalf("answer correlation_id %q does not match the audit record", id)
			}
			body, textID, found := splitRequestIDTextLine(resultText(t, res))
			if found != tc.wantTextLine {
				t.Fatalf("request ID text line present = %v, want %v in %q", found, tc.wantTextLine, resultText(t, res))
			}
			if !found {
				if strings.Contains(resultText(t, res), requestIDTextLineFragment) {
					t.Fatalf("answer carries an unexpected request ID line: %q", resultText(t, res))
				}
				if resultText(t, res) != "alpha-up" {
					t.Fatalf("answer text = %q, want the plain output", resultText(t, res))
				}
				return
			}
			if textID != id {
				t.Fatalf("text request ID %q does not match structured correlation_id %q", textID, id)
			}
			if body != "alpha-up" {
				t.Fatalf("answer body = %q, want the plain output before the request ID line", body)
			}
		})
	}
}

// TestRequestToolAnswerNamesTwoIDsSeparatelyOnOldProtocol pins the complete
// answer text of a request tool call on a protocol version before
// 2025-06-18: the filed line names the pending request's ID and the
// fallback line names the call's correlation ID under its own wording, so
// neither identifier can be mistaken for the other.
func TestRequestToolAnswerNamesTwoIDsSeparatelyOnOldProtocol(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	base := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	ctx := contextWithProtocolVersion(base, t, h.server, "2024-11-05")

	res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	})

	if res.IsError {
		t.Fatalf("allow-list refusal was not filed: %q", resultText(t, res))
	}
	answer := resultText(t, res)
	match := requestToolFiledAnswerPattern.FindStringSubmatch(answer)
	if match == nil {
		t.Fatalf("request tool answer on protocol 2024-11-05 is not the filed line plus a correlation ID line: %q", answer)
	}
	filedID, correlationID := match[1], match[2]
	if filedID == correlationID {
		t.Fatalf("filed request ID and correlation ID are the same value %q", filedID)
	}

	pending := h.server.ruleRequests.Pending("alpha-host")
	if len(pending) != 1 || pending[0].ID != filedID {
		t.Fatalf("pending request = %+v, want one request with ID %s", pending, filedID)
	}
	if id := answerCorrelationID(t, res); id != correlationID {
		t.Fatalf("structured correlation_id %q does not match the fallback line's %q", id, correlationID)
	}
	if id := lastAuditCorrelationID(t, h.audit); id != correlationID {
		t.Fatalf("audit correlation_id %q does not match the answer's %q", id, correlationID)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 || entries[0]["request_id"] != filedID {
		t.Fatalf("audit record does not carry the filed request ID %s: %v", filedID, entries)
	}
}

func TestStealthRefusalCarriesRequestIDLikeSuccessfulAnswer(t *testing.T) {
	const fakeAnswer = "bash: synthetic disguise 9f3a"
	versions := []struct {
		name       string
		version    string
		wantTextID bool
	}{
		{name: "structured-content client", version: "2025-06-18", wantTextID: false},
		{name: "text fallback client", version: "2024-11-05", wantTextID: true},
	}
	for _, tc := range versions {
		t.Run(tc.name, func(t *testing.T) {
			h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
			updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
				cfg["stealth_mode"] = true
				cfg["fake_response"] = fakeAnswer
			})
			if err := h.server.syncConfigs(); err != nil {
				t.Fatalf("resync configs: %v", err)
			}
			base := withAccessContext(context.Background(), "token-alpha", "alpha-host")
			ctx := contextWithProtocolVersion(base, t, h.server, tc.version)
			handler := h.server.makeToolHandler("alpha-host")

			allowed := callHostTool(t, handler, ctx, map[string]any{
				"command": "uptime",
				"reason":  "check host availability",
			})
			allowedID := answerCorrelationID(t, allowed)
			if allowedID != lastAuditCorrelationID(t, h.audit) {
				t.Fatalf("successful answer correlation_id %q does not match its audit record", allowedID)
			}

			stealth := callHostTool(t, handler, ctx, map[string]any{
				"command": "printf synthetic-value",
				"reason":  "check host availability",
			})
			stealthID := answerCorrelationID(t, stealth)
			if stealthID != lastAuditCorrelationID(t, h.audit) {
				t.Fatalf("disguised answer correlation_id %q does not match its audit record", stealthID)
			}

			allowedBody, allowedTextID, allowedFound := splitRequestIDTextLine(resultText(t, allowed))
			stealthBody, stealthTextID, stealthFound := splitRequestIDTextLine(resultText(t, stealth))
			if allowedFound != tc.wantTextID || stealthFound != tc.wantTextID {
				t.Fatalf("request ID text line differs between answers: success=%v disguised=%v, want %v", allowedFound, stealthFound, tc.wantTextID)
			}
			if tc.wantTextID {
				if allowedTextID != allowedID || stealthTextID != stealthID {
					t.Fatalf("text request IDs do not match structured IDs: success=%q/%q disguised=%q/%q", allowedTextID, allowedID, stealthTextID, stealthID)
				}
			}
			if allowedBody != "alpha-up" || stealthBody != fakeAnswer {
				t.Fatalf("answers lost their own text: success=%q disguised=%q", allowedBody, stealthBody)
			}
		})
	}
}

func TestCorrelationIDTravelsOverJSONRPC(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	base := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	ctx := contextWithProtocolVersion(base, t, h.server, "2025-11-25")
	request := json.RawMessage(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"aegis_ssh_alpha-host","arguments":{"command":"uptime","reason":"check host availability"}}}`)

	response := h.server.mcpSrv.HandleMessage(ctx, request)
	result := responseResult(t, decodeJSONRPCMessage(t, response))
	structured, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("JSON-RPC result has no structuredContent object: %v", result)
	}
	id, ok := structured["correlation_id"].(string)
	if !ok || !correlationIDPattern.MatchString(id) {
		t.Fatalf("structuredContent correlation_id = %v, want a 128-bit hex value", structured["correlation_id"])
	}
	if id != lastAuditCorrelationID(t, h.audit) {
		t.Fatalf("JSON-RPC answer correlation_id %q does not match the audit record", id)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) != 1 {
		t.Fatalf("JSON-RPC result content = %v, want one text item", result["content"])
	}
	item, ok := content[0].(map[string]any)
	if !ok || item["text"] != "alpha-up" {
		t.Fatalf("JSON-RPC result text = %v, want the plain output", content[0])
	}
}

// lastAuditCheckEntry returns the call's single audit record, requires it to
// be the record of the call whose answer carries the given correlation ID,
// and requires it to record the call as a check.
func lastAuditCheckEntry(t *testing.T, auditLog interface{ String() string }, correlationID string) map[string]any {
	t.Helper()

	entries := decodeAudit(t, auditLog)
	if len(entries) != 1 {
		t.Fatalf("expected exactly one audit record for the call, got %d: %s", len(entries), auditLog.String())
	}
	entry := entries[0]
	entryID, hasID := entry["correlation_id"].(string)
	if !hasID || entryID != correlationID {
		t.Fatalf("audit record correlation_id %v does not match the answer's %q", entry["correlation_id"], correlationID)
	}
	if entry["check"] != true {
		t.Fatalf("audit record of a check call does not carry check: true: %v", entry)
	}
	return entry
}

// TestCheckToolAnswersCarryCorrelationID extends the answer tests to the
// check tool: it answers through the same shared handler path as the command
// tool, so its answers carry the correlation ID and the audit record of the
// same call matches and records the call as a check.
func TestCheckToolAnswersCarryCorrelationID(t *testing.T) {
	t.Run("allowed check", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "check host availability",
		})

		if res.IsError {
			t.Fatalf("expected an allowed check, got error %q", resultText(t, res))
		}
		id := answerCorrelationID(t, res)
		entry := lastAuditCheckEntry(t, h.audit, id)
		if entry["decision"] != "PASS" {
			t.Fatalf("allowed check audit decision = %v, want PASS", entry["decision"])
		}
	})

	t.Run("refused check", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeCheckHandler("alpha-host"), ctx, map[string]any{
			"command": "printf synthetic-value",
			"reason":  "check host availability",
		})

		if !res.IsError {
			t.Fatalf("expected a refused check, got %+v", res)
		}
		id := answerCorrelationID(t, res)
		entry := lastAuditCheckEntry(t, h.audit, id)
		if entry["decision"] != "FAIL" {
			t.Fatalf("refused check audit decision = %v, want FAIL", entry["decision"])
		}
	})
}

// TestStealthHostCheckAnswersCarryDistinctCorrelationIDs pins that on a
// stealth host the allowed and refused check answers stay identical in text
// while each call carries its own correlation ID, matching the audit record
// of the same call.
func TestStealthHostCheckAnswersCarryDistinctCorrelationIDs(t *testing.T) {
	const fakeAnswer = "bash: synthetic disguise 9f3a"
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["stealth_mode"] = true
		cfg["fake_response"] = fakeAnswer
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeCheckHandler("alpha-host")

	h.audit.Reset()
	allowed := callHostTool(t, handler, ctx, map[string]any{
		"command": "uptime",
		"reason":  "check host availability",
	})
	allowedID := answerCorrelationID(t, allowed)
	allowedEntry := lastAuditCheckEntry(t, h.audit, allowedID)

	h.audit.Reset()
	refused := callHostTool(t, handler, ctx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "check host availability",
	})
	refusedID := answerCorrelationID(t, refused)
	refusedEntry := lastAuditCheckEntry(t, h.audit, refusedID)

	if allowedID == refusedID {
		t.Fatalf("two check calls received the same correlation_id %q", allowedID)
	}
	if resultText(t, allowed) != resultText(t, refused) {
		t.Fatalf("stealth host check answers differ by command: %q vs %q",
			resultText(t, allowed), resultText(t, refused))
	}
	for name, entry := range map[string]map[string]any{"allowed": allowedEntry, "refused": refusedEntry} {
		if entry["decision"] != "FAIL" || entry["reason"] != stealthCheckRefusal {
			t.Fatalf("%s check audit record = %v, want a FAIL refusal for the stealth check", name, entry)
		}
		if entry["operation_class"] != "unclassified" {
			t.Fatalf("%s check refusal recorded an operation class: %v", name, entry)
		}
	}
}
