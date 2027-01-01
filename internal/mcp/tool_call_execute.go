package mcp

import (
	"github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	sshexec "aegis-ssh-mcp/internal/ssh"
)

// executeCommand runs the validated command in one SSH session and turns the
// result or error into the call's final outcome.
func (call *toolCall) executeCommand(cmd validatedCommand) callOutcome {
	ctx := sshexec.WithRequestID(call.ctx, call.correlationID)
	result, err := sshexec.ExecuteContext(ctx, call.execCfg, cmd.normalized)
	if err != nil {
		entry := audit.Entry{
			OperationClass: call.operationClass,
			Decision:       "ERROR",
			Reason:         err.Error(),
		}
		if call.ctx.Err() != nil {
			entry.Decision = "CANCELLED"
			entry.Reason = "request context cancelled; command aborted"
		}
		return callOutcome{
			result: mcp.NewToolResultError("SSH execution error: " + err.Error()),
			entry:  entry,
		}
	}

	return callOutcome{
		result: mcp.NewToolResultText(formatOutput(result)),
		entry: audit.Entry{
			OperationClass:    call.operationClass,
			Decision:          "PASS",
			ExitCode:          result.ExitCode,
			RequestIDDelivery: string(result.RequestIDDelivery),
		},
	}
}
