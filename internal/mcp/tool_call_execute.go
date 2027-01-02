package mcp

import (
	"github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/audit"
	sshexec "aegis-ssh-mcp/internal/ssh"
)

// executeCommand runs the validated command in one SSH session and turns the
// result or error into the call's final outcome.  The session is bounded by
// the earliest access end of the call as well as by the command time limit,
// so a command running when the end arrives is stopped like at its time
// limit.
func (call *toolCall) executeCommand(cmd validatedCommand) callOutcome {
	ctx := sshexec.WithRequestID(call.ctx, call.correlationID)
	execCtx, cancel := call.executionContext(ctx)
	defer cancel()

	result, err := sshexec.ExecuteContext(execCtx, call.execCfg, cmd.normalized)
	if err != nil {
		if reason, stopped := call.stoppedAtAccessEnd(); stopped {
			return callOutcome{
				result: stoppedCommandAnswer(call.execCfg, reason),
				entry: audit.Entry{
					OperationClass: call.operationClass,
					Decision:       "CANCELLED",
					Reason:         reason + "; command stopped",
					StealthMode:    call.execCfg.StealthMode,
				},
			}
		}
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
