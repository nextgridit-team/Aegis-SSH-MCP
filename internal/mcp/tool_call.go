package mcp

import (
	"context"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/command"
	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/limit"
)

// toolCall carries the state of one host tool invocation from the request
// through every check to the single audit record.
type toolCall struct {
	server        *AegisServer
	ctx           context.Context
	req           mcp.CallToolRequest
	alias         string
	start         time.Time
	correlationID string
	actor         string

	cfg         *config.HostConfig
	exists      bool
	agentReason string
	targetHost  string
	rawCommand  string
	commandText string

	execCfg        *config.HostConfig
	parsed         *command.Parsed
	operationClass string
	validated      validatedCommand

	// limitTicket holds the running-command place of an accepted call.
	limitTicket *limit.Ticket
}

// callOutcome is the plain result of one step: the answer for the caller and
// the decision fields of the call's audit record.
type callOutcome struct {
	result *mcp.CallToolResult
	entry  audit.Entry
}

// makeToolHandler returns the ToolHandlerFunc for a specific host alias.
func (a *AegisServer) makeToolHandler(alias string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		call := a.newToolCall(ctx, req, alias)
		defer call.releaseLimitTicket()
		outcome := call.run()
		call.record(outcome.entry)
		attachRequestID(ctx, outcome.result, call.correlationID)
		return outcome.result, nil
	}
}

func (a *AegisServer) newToolCall(ctx context.Context, req mcp.CallToolRequest, alias string) *toolCall {
	call := &toolCall{
		server:        a,
		ctx:           ctx,
		req:           req,
		alias:         alias,
		start:         time.Now(),
		correlationID: audit.NewCorrelationID(),
		actor:         actorFromContext(ctx),
	}

	a.mu.RLock()
	call.cfg, call.exists = a.configs[alias]
	a.mu.RUnlock()

	call.agentReason = sanitizedAgentReason(rawAgentReason(req), call.cfg)
	call.targetHost = requestedTargetHost(call.cfg, req)
	return call
}

// run applies the checks in their fixed order and stops at the first outcome
// that ends the call, then executes the command the checks accepted.
func (call *toolCall) run() callOutcome {
	checks := []func() *callOutcome{
		call.rejectEmptyCommand,
		call.rejectUnauthorizedCaller,
		call.rejectRemovedHost,
		call.enforceCommandLimits,
		call.rejectMissingReason,
		call.resolveExecutionConfig,
		call.parseCommand,
		call.validateCommand,
	}
	for _, check := range checks {
		if outcome := check(); outcome != nil {
			return *outcome
		}
	}
	return call.executeCommand(call.validated)
}

// record writes the call's single audit record. It stamps every
// request-scoped field here so no step can forget the correlation ID, actor,
// configured host or agent reason.
func (call *toolCall) record(entry audit.Entry) {
	entry.CorrelationID = call.correlationID
	entry.Actor = call.actor
	entry.ConfiguredHost = call.alias
	entry.OperationClass = audit.OperationClass(entry.OperationClass)
	entry.Reason = audit.Reason(entry.Reason)
	entry.AgentReason = call.agentReason
	if call.cfg != nil && call.cfg.LogCommands {
		entry.Command = loggedCommand(call.commandText, call.cfg)
		entry.TargetHost = loggedTargetHost(call.targetHost, call.cfg)
	}
	entry.DurationMs = time.Since(call.start).Milliseconds()
	call.server.logger.Log(entry)
}

// blockedOutcome is a plain refusal: one FAIL audit entry and an error answer.
func blockedOutcome(reason, answer string) callOutcome {
	return callOutcome{
		result: mcp.NewToolResultError(answer),
		entry: audit.Entry{
			OperationClass: "unclassified",
			Decision:       "FAIL",
			Reason:         reason,
		},
	}
}
