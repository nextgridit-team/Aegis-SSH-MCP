package mcp

import (
	"fmt"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"

	"aegis-ssh-mcp/internal/config"
)

// rejectEmptyCommand stops a call whose command argument is missing or blank.
func (call *toolCall) rejectEmptyCommand() *callOutcome {
	call.rawCommand = strings.TrimSpace(call.req.GetString("command", ""))
	call.commandText = call.rawCommand
	if call.rawCommand != "" {
		return nil
	}
	outcome := blockedOutcome(
		"'command' parameter must be a non-empty string",
		"'command' parameter must be a non-empty string",
	)
	return &outcome
}

// rejectUnauthorizedCaller stops a caller that is not authorized for the host.
func (call *toolCall) rejectUnauthorizedCaller() *callOutcome {
	if aliasAllowedForContext(call.ctx, call.alias) {
		return nil
	}
	outcome := blockedOutcome(
		"bearer token is not authorized for this host",
		fmt.Sprintf("AEGIS BLOCKED - bearer token is not authorized for host %q", call.alias),
	)
	return &outcome
}

// rejectRemovedHost stops a call whose host is no longer in the registry.
func (call *toolCall) rejectRemovedHost() *callOutcome {
	if call.exists {
		return nil
	}
	outcome := blockedOutcome(
		"host has been removed from the Aegis registry",
		fmt.Sprintf("host %q has been removed from the Aegis registry", call.alias),
	)
	return &outcome
}

// rejectMissingReason stops a call that omitted the reason its host requires.
func (call *toolCall) rejectMissingReason() *callOutcome {
	if !call.cfg.RequiresReason() || call.agentReason != "" {
		return nil
	}
	outcome := blockedOutcome(missingReasonMessage, "AEGIS BLOCKED - "+missingReasonMessage)
	return &outcome
}

// resolveExecutionConfig builds the host config for this request, including
// the caller-supplied target host of a dynamic profile.
func (call *toolCall) resolveExecutionConfig() *callOutcome {
	execCfg, _, err := executionConfigForRequest(call.cfg, call.req)
	if err != nil {
		outcome := blockedOutcome(err.Error(), "AEGIS BLOCKED - "+err.Error())
		return &outcome
	}
	call.execCfg = execCfg
	return nil
}

func executionConfigForRequest(cfg *config.HostConfig, req mcp.CallToolRequest) (*config.HostConfig, string, error) {
	execCfg := *cfg
	if cfg.ConfigType != config.ConfigTypeDynamic {
		return &execCfg, execCfg.HostIP, nil
	}

	targetHost := strings.TrimSpace(req.GetString("host", ""))
	if targetHost == "" {
		return nil, "", fmt.Errorf("'host' parameter must be a non-empty string")
	}

	execCfg.HostIP = targetHost
	return &execCfg, targetHost, nil
}
