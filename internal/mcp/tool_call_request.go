package mcp

import (
	"errors"
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/rulerequest"
	"aegis-ssh-mcp/internal/rules"
)

// stealthRequestRefusal is the answer and audit reason for a rule request on
// a host whose config enables stealth mode.  Such a host does not offer the
// request tool; a direct call is refused without inspecting the command so
// the flow cannot reveal that a refusal happened.
const stealthRequestRefusal = "rule requests are not available for this host"

// requestFiledAnswerFormat is the answer for a stored rule request.  It names
// only the request ID: no pattern of the profile, no neighbour command and
// nothing about who decides the request.
const requestFiledAnswerFormat = "AEGIS REQUEST FILED - request id: %s"

// rejectStealthHostRequest refuses a rule request for a host that enables
// stealth mode.  It never applies to a real call or a check.
func (call *toolCall) rejectStealthHostRequest() *callOutcome {
	if !call.isRequest() || !call.cfg.StealthMode {
		return nil
	}
	outcome := blockedOutcome(stealthRequestRefusal, "AEGIS BLOCKED - "+stealthRequestRefusal)
	return &outcome
}

// handleRuleRequest decides a request-tool call from the rule validation
// result.  Only a refusal that comes solely from matching no allow-list entry
// files a request; an allowed command, a blacklist match, a parent-directory
// refusal or a pipeline refusal files nothing and keeps the refusal answer.
func (call *toolCall) handleRuleRequest(validation rules.ValidationResult) *callOutcome {
	call.operationClass = "unclassified"
	if validation.Passed || validation.ExecutableWhitelisted {
		call.operationClass = audit.OperationClass(call.parsed.Executable)
	}

	if validation.Passed {
		return call.requestNotFiled(
			"command is already allowed on this host",
			"AEGIS BLOCKED - the command is already allowed on this host; no rule request is needed",
		)
	}
	if !validation.AllowListMiss {
		return &callOutcome{
			result: call.refusalResult(validation.Reason),
			entry: audit.Entry{
				OperationClass: call.operationClass,
				Decision:       "FAIL",
				Reason:         validation.Reason,
				StealthMode:    call.execCfg.StealthMode,
			},
		}
	}
	return call.fileRuleRequest()
}

// fileRuleRequest derives the anchored rule from the parsed command and stores
// one pending request for the host.  The answer carries only the request ID.
func (call *toolCall) fileRuleRequest() *callOutcome {
	rule, ok := rules.DerivedRequestRule(call.parsed)
	if !ok {
		return call.requestTooLong()
	}

	request, _, err := call.server.ruleRequests.File(call.alias, call.parsed.Normalized, rule)
	if err != nil {
		return call.requestStoreFailure(err)
	}

	return &callOutcome{
		result: mcp.NewToolResultText(fmt.Sprintf(requestFiledAnswerFormat, request.ID)),
		entry: audit.Entry{
			OperationClass:   call.operationClass,
			Decision:         "PASS",
			RuleRequest:      true,
			RequestID:        request.ID,
			RequestedCommand: prepareLoggedText(call.parsed.Normalized, call.cfg, audit.NormalizeCommand, audit.Command),
			DerivedRule:      prepareLoggedText(rule, call.cfg, audit.NormalizeCommand, audit.DerivedRule),
		},
	}
}

// requestTooLong is the refusal for a command whose normalized text is over
// the size a rule request may carry.
func (call *toolCall) requestTooLong() *callOutcome {
	return call.requestNotFiled(
		"command is too long to request",
		"AEGIS BLOCKED - the command is too long to file a rule request",
	)
}

// requestStoreFailure turns a pending-store error into a refusal that files
// nothing.  The store error text is not echoed to the caller.
func (call *toolCall) requestStoreFailure(err error) *callOutcome {
	switch {
	case errors.Is(err, rulerequest.ErrPendingListFull):
		return call.requestNotFiled(
			"pending rule request list for this host is full",
			"AEGIS BLOCKED - pending rule request list for this host is full; no request was filed",
		)
	case errors.Is(err, rulerequest.ErrTextTooLong):
		return call.requestTooLong()
	default:
		return call.requestNotFiled(
			"rule request could not be stored",
			"AEGIS BLOCKED - the rule request could not be stored; no request was filed",
		)
	}
}

// requestNotFiled is a refusal of a request-tool call that stored nothing.
func (call *toolCall) requestNotFiled(reason, answer string) *callOutcome {
	return &callOutcome{
		result: mcp.NewToolResultError(answer),
		entry: audit.Entry{
			OperationClass: call.operationClass,
			Decision:       "FAIL",
			Reason:         reason,
		},
	}
}
