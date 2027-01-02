package mcp

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/rules"
)

var requestAnswerPattern = regexp.MustCompile(`^AEGIS REQUEST FILED - request id: ([0-9a-f]{32})$`)

func requestIDFromAnswer(t *testing.T, resText string) string {
	t.Helper()

	match := requestAnswerPattern.FindStringSubmatch(resText)
	if match == nil {
		t.Fatalf("request answer %q does not carry only a request ID", resText)
	}
	return match[1]
}

func TestRequestToolListedForNonStealthHostAndHiddenOnStealthHost(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_check_alpha-host,aegis_request_alpha-host,aegis_ssh_alpha-host,aegis_status" {
		t.Fatalf("unexpected alpha tool list: %q", got)
	}

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["stealth_mode"] = true
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_check_alpha-host,aegis_ssh_alpha-host,aegis_status" {
		t.Fatalf("stealth host still offers the request tool: %q", got)
	}
	if got := visibleToolNames(t, h.server, "token-beta", "beta-host"); got != "aegis_check_beta-host,aegis_request_beta-host,aegis_ssh_beta-host,aegis_status" {
		t.Fatalf("other host tool list changed after stealth toggle: %q", got)
	}

	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["stealth_mode"] = false
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs again: %v", err)
	}
	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_check_alpha-host,aegis_request_alpha-host,aegis_ssh_alpha-host,aegis_status" {
		t.Fatalf("request tool did not return after stealth toggle: %q", got)
	}
}

func TestRequestToolSchemaAndAnnotations(t *testing.T) {
	t.Parallel()

	srv := &AegisServer{}

	fixed := decodeJSONRPCMessage(t, srv.requestTool(&config.HostConfig{
		ConfigType:  config.ConfigTypeHost,
		Alias:       "alpha-host",
		HostIP:      "192.0.2.10",
		SSHUser:     "operator",
		SSHPort:     22,
		RuleProfile: "test-readonly",
	}).Tool)
	assertToolAnnotations(t, fixed, map[string]any{
		"readOnlyHint":    false,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   false,
	})
	fixedSchema, ok := fixed["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("request tool has no inputSchema object: %v", fixed)
	}
	if got, want := fmt.Sprint(fixedSchema["required"]), "[command reason]"; got != want {
		t.Fatalf("unexpected fixed request schema required list: %v", fixedSchema["required"])
	}
	fixedProps, ok := fixedSchema["properties"].(map[string]any)
	if !ok || len(fixedProps) != 2 {
		t.Fatalf("fixed request tool exposes unexpected properties: %v", fixedSchema["properties"])
	}
	if _, exists := fixedProps["rule"]; exists {
		t.Fatal("request tool schema lets the caller supply a rule")
	}

	dynamic := decodeJSONRPCMessage(t, srv.requestTool(&config.HostConfig{
		ConfigType:  config.ConfigTypeDynamic,
		Alias:       "alpha-dynamic",
		SSHUser:     "operator",
		SSHPort:     22,
		RuleProfile: "test-readonly",
	}).Tool)
	dynamicSchema, ok := dynamic["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("dynamic request tool has no inputSchema object: %v", dynamic)
	}
	if got, want := fmt.Sprint(dynamicSchema["required"]), "[host command reason]"; got != want {
		t.Fatalf("unexpected dynamic request schema required list: %v", dynamicSchema["required"])
	}
}

func TestRuleRequestFilesAllowListRefusalAndAnswersOnlyRequestID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		command        string
		normalized     string
		derivedRule    string
		operationClass string
	}{
		{
			name:           "executable allow-list miss",
			command:        "printf synthetic-value",
			normalized:     "printf synthetic-value",
			derivedRule:    "^printf synthetic-value$",
			operationClass: "unclassified",
		},
		{
			name:           "command shape allow-list miss",
			command:        "uptime extra",
			normalized:     "uptime extra",
			derivedRule:    "^uptime extra$",
			operationClass: "uptime",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
			ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
			handler := h.server.makeRequestHandler("alpha-host")

			res := callHostTool(t, handler, ctx, map[string]any{
				"command": tc.command,
				"reason":  "ask for a rule for this command",
				"rule":    "^.*$",
			})

			if res.IsError {
				t.Fatalf("allow-list refusal was not filed: %q", resultText(t, res))
			}
			answer := resultText(t, res)
			id := requestIDFromAnswer(t, answer)
			for _, hidden := range []string{"test-readonly", "^uptime$", "whitelist", "operator", "human", "approve"} {
				if strings.Contains(answer, hidden) {
					t.Fatalf("request answer leaked %q: %q", hidden, answer)
				}
			}
			if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
				t.Fatalf("rule request reached the host: auths=%d execs=%d", auths, execs)
			}

			pending := h.server.ruleRequests.Pending("alpha-host")
			if len(pending) != 1 {
				t.Fatalf("pending request count = %d, want 1", len(pending))
			}
			if pending[0].ID != id || pending[0].Command != tc.normalized || pending[0].Rule != tc.derivedRule {
				t.Fatalf("stored request = %+v, want id %s command %q rule %q", pending[0], id, tc.normalized, tc.derivedRule)
			}

			assertAuditRecord(t, h.audit, map[string]any{
				"actor":             audit.ActorID("token-alpha"),
				"configured_host":   "alpha-host",
				"operation_class":   tc.operationClass,
				"decision":          "PASS",
				"rule_request":      true,
				"request_id":        id,
				"requested_command": tc.normalized,
				"derived_rule":      tc.derivedRule,
				"agent_reason":      "ask for a rule for this command",
			})
		})
	}
}

func TestRuleRequestFilesNothingForOtherRefusals(t *testing.T) {
	t.Run("command already allowed", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime",
			"reason":  "ask for a rule for this command",
		})

		assertToolError(t, res, "AEGIS BLOCKED - the command is already allowed on this host; no rule request is needed")
		if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
			t.Fatalf("allowed command filed %d requests", got)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "uptime",
			"decision":        "FAIL",
			"reason":          "command is already allowed on this host",
			"agent_reason":    "ask for a rule for this command",
		})
	})

	t.Run("command did not parse", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime; id",
			"reason":  "ask for a rule for this command",
		})

		const parseReason = `shell control operator ";" is not allowed - use pipelines only, without redirects or command chaining`
		assertToolError(t, res, "AEGIS BLOCKED - "+parseReason)
		if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
			t.Fatalf("unparsed command filed %d requests", got)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          parseReason,
			"agent_reason":    "ask for a rule for this command",
		})
	})

	t.Run("parent directory operand", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime ../x",
			"reason":  "ask for a rule for this command",
		})

		const pathReason = "command contains a parent directory reference in an operand"
		assertToolError(t, res, "AEGIS BLOCKED - "+pathReason)
		if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
			t.Fatalf("parent-directory refusal filed %d requests", got)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          pathReason,
			"agent_reason":    "ask for a rule for this command",
		})
	})

	t.Run("blacklist match", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		profile := `{"profile_name":"test-readonly","executable_whitelist_regex":["^uptime$"],"whitelist_regex":["^uptime$"],"blacklist_regex":["^forbidden$"]}`
		if err := os.WriteFile(filepath.Join(h.server.rulesDir, "test-readonly.json"), []byte(profile), 0o600); err != nil {
			t.Fatalf("write rule profile: %v", err)
		}
		h.server.reloadRules()
		h.audit.Reset()
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
			"command": "forbidden",
			"reason":  "ask for a rule for this command",
		})

		const blacklistReason = "command matches blacklist pattern /^forbidden$/"
		assertToolError(t, res, "AEGIS BLOCKED - "+blacklistReason)
		if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
			t.Fatalf("blacklist refusal filed %d requests", got)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "unclassified",
			"decision":        "FAIL",
			"reason":          blacklistReason,
			"agent_reason":    "ask for a rule for this command",
		})
	})

	t.Run("pipeline filter refusal", func(t *testing.T) {
		h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
		ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

		res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
			"command": "uptime | grep x /etc/passwd",
			"reason":  "ask for a rule for this command",
		})

		const pipelineReason = "pipeline segment 2 grep filters must provide exactly one pattern and no file operands"
		assertToolError(t, res, "AEGIS BLOCKED - "+pipelineReason)
		if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
			t.Fatalf("pipeline refusal filed %d requests", got)
		}
		assertAuditRecord(t, h.audit, map[string]any{
			"actor":           audit.ActorID("token-alpha"),
			"configured_host": "alpha-host",
			"operation_class": "uptime",
			"decision":        "FAIL",
			"reason":          pipelineReason,
			"agent_reason":    "ask for a rule for this command",
		})
	})
}

func TestRuleRequestRejectsUnauthorizedMissingReasonAndRemovedHost(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	handler := h.server.makeRequestHandler("alpha-host")

	betaCtx := withAccessContext(context.Background(), "token-beta", "beta-host")
	unauthorized := callHostTool(t, handler, betaCtx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	})
	assertToolError(t, unauthorized, `AEGIS BLOCKED - bearer token is not authorized for host "alpha-host"`)

	alphaCtx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	noReason := callHostTool(t, handler, alphaCtx, map[string]any{
		"command": "printf synthetic-value",
	})
	assertToolError(t, noReason, "AEGIS BLOCKED - "+missingReasonMessage)

	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
		t.Fatalf("rejected callers filed %d requests", got)
	}

	if err := os.Remove(filepath.Join(h.server.configsDir, "alpha-host.json")); err != nil {
		t.Fatalf("remove config: %v", err)
	}
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	removed := callHostTool(t, handler, alphaCtx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	})
	assertToolError(t, removed, `host "alpha-host" has been removed from the Aegis registry`)
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
		t.Fatalf("removed host filed %d requests", got)
	}
}

func TestRuleRequestDuplicateShapeReturnsSameIDAndCountsOnce(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeRequestHandler("alpha-host")
	args := map[string]any{
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	}

	first := callHostTool(t, handler, ctx, args)
	second := callHostTool(t, handler, ctx, args)

	firstID := requestIDFromAnswer(t, resultText(t, first))
	secondID := requestIDFromAnswer(t, resultText(t, second))
	if firstID != secondID {
		t.Fatalf("same command filed two requests: %s and %s", firstID, secondID)
	}
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 1 {
		t.Fatalf("pending request count = %d, want 1", got)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 2 {
		t.Fatalf("expected two audit records, got %d", len(entries))
	}
	for _, entry := range entries {
		if entry["request_id"] != firstID || entry["decision"] != "PASS" || entry["rule_request"] != true {
			t.Fatalf("unexpected duplicate request audit record: %v", entry)
		}
	}
}

func TestRuleRequestRefusesOverBoundListAndWritesEveryRequestRecord(t *testing.T) {
	t.Parallel()

	// The per-minute budget is raised past the pending-list bound so this
	// test measures the literal 64-entry list bound, not the rate limit.
	h := newLimitHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"},
		map[string]any{"max_commands_per_minute": 100})
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeRequestHandler("alpha-host")

	seen := make(map[string]bool)
	for i := 0; i < 64; i++ {
		res := callHostTool(t, handler, ctx, map[string]any{
			"command": fmt.Sprintf("printf synthetic-%d", i),
			"reason":  "ask for a rule for this command",
		})
		if res.IsError {
			t.Fatalf("request %d was refused: %q", i, resultText(t, res))
		}
		id := requestIDFromAnswer(t, resultText(t, res))
		if seen[id] {
			t.Fatalf("request ID %q was reused", id)
		}
		seen[id] = true
	}
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 64 {
		t.Fatalf("pending request count = %d, want 64", got)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 64 {
		t.Fatalf("expected one audit record per filed request, got %d", len(entries))
	}

	overflow := callHostTool(t, handler, ctx, map[string]any{
		"command": "printf synthetic-overflow",
		"reason":  "ask for a rule for this command",
	})
	assertToolError(t, overflow, "AEGIS BLOCKED - pending rule request list for this host is full; no request was filed")
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 64 {
		t.Fatalf("pending request count grew over the bound: %d", got)
	}
	entries = decodeAudit(t, h.audit)
	last := entries[len(entries)-1]
	if last["decision"] != "FAIL" || last["reason"] != "pending rule request list for this host is full" {
		t.Fatalf("unexpected over-bound audit record: %v", last)
	}
	if _, hasRequestID := last["request_id"]; hasRequestID {
		t.Fatalf("over-bound refusal carries a request ID: %v", last)
	}
}

func TestRuleRequestBoundsCommandLength(t *testing.T) {
	t.Parallel()

	literalLimit := 1000
	if rules.MaxRequestCommandLength != literalLimit {
		t.Fatalf("MaxRequestCommandLength = %d, want %d", rules.MaxRequestCommandLength, literalLimit)
	}

	atLimit := "printf " + strings.Repeat("x", 1000-len("printf "))
	overLimit := "printf " + strings.Repeat("x", 1001-len("printf "))

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeRequestHandler("alpha-host")

	over := callHostTool(t, handler, ctx, map[string]any{
		"command": overLimit,
		"reason":  "ask for a rule for this command",
	})
	assertToolError(t, over, "AEGIS BLOCKED - the command is too long to file a rule request")
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
		t.Fatalf("oversized command filed %d requests", got)
	}

	at := callHostTool(t, handler, ctx, map[string]any{
		"command": atLimit,
		"reason":  "ask for a rule for this command",
	})
	if at.IsError {
		t.Fatalf("command at the length limit was refused: %q", resultText(t, at))
	}
	requestIDFromAnswer(t, resultText(t, at))
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 1 {
		t.Fatalf("command at the length limit stored %d requests", got)
	}

	// The bound applies to the normalized command that is stored, not to the
	// raw input: quoting can push the normalized form past the limit.
	longRaw := `printf "` + strings.Repeat("a'b", 300) + `"`
	if len(longRaw) >= literalLimit {
		t.Fatalf("fixture raw command is already %d characters", len(longRaw))
	}
	normalized := callHostTool(t, handler, ctx, map[string]any{
		"command": longRaw,
		"reason":  "ask for a rule for this command",
	})
	assertToolError(t, normalized, "AEGIS BLOCKED - the command is too long to file a rule request")
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 1 {
		t.Fatalf("command normalizing past the limit stored a request: %d", got)
	}
}

func TestDynamicRuleRequestNeedsAndUsesHostArgument(t *testing.T) {
	t.Parallel()

	h := newDynamicHarness(t, false, "dynamic-up")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")
	handler := h.server.makeRequestHandler("alpha-dynamic")

	missing := callHostTool(t, handler, ctx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	})
	assertToolError(t, missing, "AEGIS BLOCKED - 'host' parameter must be a non-empty string")

	target, _, err := net.SplitHostPort(h.host.listener.Addr().String())
	if err != nil {
		t.Fatalf("split fixture address: %v", err)
	}
	target = config.NormalizeHost(target)
	res := callHostTool(t, handler, ctx, map[string]any{
		"host":    target,
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	})
	if res.IsError {
		t.Fatalf("dynamic allow-list refusal was not filed: %q", resultText(t, res))
	}
	requestIDFromAnswer(t, resultText(t, res))
	if got := len(h.server.ruleRequests.Pending("alpha-dynamic")); got != 1 {
		t.Fatalf("pending request count = %d, want 1", got)
	}
	stored := h.server.ruleRequests.Pending("alpha-dynamic")[0]
	if stored.TargetHost != target {
		t.Fatalf("stored request target host = %q, want %q", stored.TargetHost, target)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 2 {
		t.Fatalf("expected the missing-host refusal and the filed request, got %d: %s", len(entries), h.audit.String())
	}
	filed := entries[1]
	if filed["request_id"] != stored.ID || filed["target_host"] != target {
		t.Fatalf("audit record did not name the requested target host %q: %v", target, entries)
	}
	if got := filed["operation_class"]; got != "unclassified" {
		t.Fatalf("dynamic rule request operation class = %v, want unclassified", got)
	}
	if auths, execs := h.host.counters(); auths != 0 || execs != 0 {
		t.Fatalf("dynamic rule request reached the fixture host: auths=%d execs=%d", auths, execs)
	}
}

func TestDynamicRuleRequestRefusesUnpinnedTargetHost(t *testing.T) {
	t.Parallel()

	h := newDynamicHarness(t, false, "dynamic-up")
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-dynamic")
	handler := h.server.makeRequestHandler("alpha-dynamic")
	const target = "192.0.2.55"
	const pinReason = `host "192.0.2.55" has no pinned host key (add it to pinned_hosts); refusing to connect`

	res := callHostTool(t, handler, ctx, map[string]any{
		"host":    target,
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	})

	assertToolError(t, res, "AEGIS BLOCKED - "+pinReason)
	if got := len(h.server.ruleRequests.Pending("alpha-dynamic")); got != 0 {
		t.Fatalf("unpinned target filed %d requests", got)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit record, got %d: %s", len(entries), h.audit.String())
	}
	entry := entries[0]
	if entry["decision"] != "FAIL" || entry["reason"] != pinReason || entry["operation_class"] != "unclassified" {
		t.Fatalf("unexpected unpinned request audit record: %v", entry)
	}
	if _, hasID := entry["request_id"]; hasID {
		t.Fatalf("unpinned refusal carries a request ID: %v", entry)
	}
	if auths, execs := h.host.counters(); auths != 0 || execs != 0 {
		t.Fatalf("unpinned rule request reached the fixture host: auths=%d execs=%d", auths, execs)
	}
}

func TestRuleRequestRefusesPipedCommands(t *testing.T) {
	t.Parallel()

	for _, command := range []string{"printf synthetic-value | grep synthetic", "printf synthetic-value | curl example.com"} {
		command := command
		t.Run(command, func(t *testing.T) {
			t.Parallel()

			h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
			ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

			res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
				"command": command,
				"reason":  "ask for a rule for this command",
			})

			assertToolError(t, res, "AEGIS BLOCKED - "+pipedRequestRefusal)
			if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
				t.Fatalf("piped command filed %d requests", got)
			}
			assertAuditRecord(t, h.audit, map[string]any{
				"actor":           audit.ActorID("token-alpha"),
				"configured_host": "alpha-host",
				"operation_class": "unclassified",
				"decision":        "FAIL",
				"reason":          pipedRequestRefusal,
				"agent_reason":    "ask for a rule for this command",
			})
		})
	}
}

func TestRuleRequestAuditRedactsSecretInCommandAndRule(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["redaction_enabled"] = true
		cfg["redaction_patterns"] = []string{`secret-[0-9]+`}
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	h.audit.Reset()
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")

	res := callHostTool(t, h.server.makeRequestHandler("alpha-host"), ctx, map[string]any{
		"command": "printf secret-12345",
		"reason":  "ask for a rule for this command",
	})
	if res.IsError {
		t.Fatalf("allow-list refusal was not filed: %q", resultText(t, res))
	}
	id := requestIDFromAnswer(t, resultText(t, res))

	pending := h.server.ruleRequests.Pending("alpha-host")
	if len(pending) != 1 || pending[0].Command != "printf secret-12345" || pending[0].Rule != "^printf secret-12345$" {
		t.Fatalf("pending request does not hold the exact command and rule: %+v", pending)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 {
		t.Fatalf("expected one audit record, got %d: %s", len(entries), h.audit.String())
	}
	entry := entries[0]
	if entry["request_id"] != id {
		t.Fatalf("audit request ID = %v, want %s", entry["request_id"], id)
	}
	if entry["requested_command"] != "printf [REDACTED]" || entry["derived_rule"] != "^printf [REDACTED]$" {
		t.Fatalf("audit record did not redact the secret: %v", entry)
	}
	if strings.Contains(h.audit.String(), "secret-12345") {
		t.Fatalf("audit record leaked the secret: %s", h.audit.String())
	}
}

func TestRuleRequestRefusedOnStealthHostWithoutInspectingTheCommand(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	updateAlphaHostConfig(t, h.server.configsDir, func(cfg map[string]any) {
		cfg["stealth_mode"] = true
		cfg["fake_response"] = "bash: command not found"
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
	h.audit.Reset()
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeRequestHandler("alpha-host")

	allowed := callHostTool(t, handler, ctx, map[string]any{
		"command": "uptime",
		"reason":  "ask for a rule for this command",
	})
	refused := callHostTool(t, handler, ctx, map[string]any{
		"command": "printf synthetic-value",
		"reason":  "ask for a rule for this command",
	})

	want := "AEGIS BLOCKED - " + stealthRequestRefusal
	assertToolError(t, allowed, want)
	assertToolError(t, refused, want)
	if got := len(h.server.ruleRequests.Pending("alpha-host")); got != 0 {
		t.Fatalf("stealth host filed %d requests", got)
	}
	if auths, execs := h.alpha.counters(); auths != 0 || execs != 0 {
		t.Fatalf("stealth host request reached the host: auths=%d execs=%d", auths, execs)
	}
	entries := decodeAudit(t, h.audit)
	if len(entries) != 2 {
		t.Fatalf("expected two audit records, got %d: %s", len(entries), h.audit.String())
	}
	for _, entry := range entries {
		if entry["decision"] != "FAIL" || entry["reason"] != stealthRequestRefusal {
			t.Fatalf("unexpected stealth request audit record: %v", entry)
		}
		if _, hasID := entry["request_id"]; hasID {
			t.Fatalf("stealth refusal carries a request ID: %v", entry)
		}
	}
}
