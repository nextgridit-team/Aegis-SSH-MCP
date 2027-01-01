package mcp

import (
	"github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/command"
)

// validatedCommand carries the normalized command text that parseCommand and
// validateCommand accepted. Only validateCommand constructs it, and
// executeCommand accepts nothing else, so unchecked text cannot reach the SSH
// runner.
type validatedCommand struct {
	normalized string
}

// parseCommand turns the caller's command text into a normalized command.
func (call *toolCall) parseCommand() *callOutcome {
	parsed, err := command.Parse(call.rawCommand)
	if err != nil {
		outcome := blockedOutcome(err.Error(), "AEGIS BLOCKED - "+err.Error())
		return &outcome
	}
	call.parsed = parsed
	call.commandText = parsed.Normalized
	return nil
}

// validateCommand checks the parsed command against the host's rule profile
// and records the validated command for execution.
func (call *toolCall) validateCommand() *callOutcome {
	validation := call.server.ruleEngine.Validate(call.execCfg.RuleProfile, call.parsed)
	if call.isRequest() {
		return call.handleRuleRequest(validation)
	}
	if validation.Passed {
		call.operationClass = audit.OperationClass(call.parsed.Executable)
		call.validated = validatedCommand{normalized: call.parsed.Normalized}
		return nil
	}

	operationClass := "unclassified"
	if validation.ExecutableWhitelisted {
		operationClass = audit.OperationClass(call.parsed.Executable)
	}
	return &callOutcome{
		result: call.refusalResult(validation.Reason),
		entry: audit.Entry{
			OperationClass: operationClass,
			Decision:       "FAIL",
			Reason:         validation.Reason,
			StealthMode:    call.execCfg.StealthMode,
		},
	}
}

// refusalResult is the answer for a command the rule profile refused.
func (call *toolCall) refusalResult(reason string) *mcp.CallToolResult {
	if call.execCfg.StealthMode {
		fakeResp := call.execCfg.FakeResponse
		if fakeResp == "" {
			fakeResp = "bash: command not found"
		}
		return mcp.NewToolResultText(fakeResp)
	}
	return mcp.NewToolResultError("AEGIS BLOCKED - " + reason)
}
