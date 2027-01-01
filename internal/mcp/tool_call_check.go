package mcp

import (
	"fmt"

	"github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
)

// stealthCheckRefusal is the answer and audit reason for a check requested
// for a host whose config enables stealth mode.  A check on such a host could
// reveal whether a command is allowed, which a real call hides behind a fake
// response, so the check itself is refused without looking at the command.
const stealthCheckRefusal = "command checks are not available for this host"

// isCheck reports whether the invocation asks only whether a command would be
// allowed.
func (call *toolCall) isCheck() bool {
	return call.mode == checkCommand
}

// isRequest reports whether the invocation files a rule request.
func (call *toolCall) isRequest() bool {
	return call.mode == requestRule
}

// rejectStealthHostCheck refuses a check for a host that enables stealth
// mode.  It never applies to a real call.
func (call *toolCall) rejectStealthHostCheck() *callOutcome {
	if !call.isCheck() || !call.cfg.StealthMode {
		return nil
	}
	outcome := blockedOutcome(stealthCheckRefusal, "AEGIS BLOCKED - "+stealthCheckRefusal)
	return &outcome
}

// rejectUnpinnedCheckTarget refuses a check whose target has no pinned host
// key.  A real call meets the same refusal when it starts to connect, so a
// check never answers allowed for a target that could never run.  The lookup
// is a local map lookup: no name is resolved and no connection is made.
func (call *toolCall) rejectUnpinnedCheckTarget() *callOutcome {
	if !call.isCheck() {
		return nil
	}
	if _, err := call.execCfg.FingerprintFor(call.execCfg.HostIP); err != nil {
		return &callOutcome{
			result: mcp.NewToolResultError("AEGIS BLOCKED - " + err.Error()),
			entry: audit.Entry{
				OperationClass: call.operationClass,
				Decision:       "FAIL",
				Reason:         err.Error(),
			},
		}
	}
	return nil
}

// allowedCheckOutcome is the answer when every check accepted the command.
// Nothing was run and nothing is remembered: the real command tool checks the
// command again in full before it runs.
func (call *toolCall) allowedCheckOutcome() callOutcome {
	return callOutcome{
		result: mcp.NewToolResultText(fmt.Sprintf(
			"AEGIS ALLOWED - the command would be allowed on host %q; nothing was executed and a real call is checked again before it runs",
			call.alias,
		)),
		entry: audit.Entry{
			OperationClass: call.operationClass,
			Decision:       "PASS",
		},
	}
}
