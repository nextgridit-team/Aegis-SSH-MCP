package mcp

import (
	"fmt"
	"os"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"aegis-ssh-mcp/internal/config"
)

// hostTool builds the live MCP tool definition and handler that runs a
// command for one host config.
func (a *AegisServer) hostTool(cfg *config.HostConfig) server.ServerTool {
	return server.ServerTool{
		Tool: mcp.NewTool(
			toolNameForAlias(cfg.Alias),
			a.commandToolOptions(cfg, a.toolDescription(cfg), hostCommandDescription, hostToolAnnotationOptions())...,
		),
		Handler: a.makeToolHandler(cfg.Alias),
	}
}

// checkTool builds the live MCP tool definition and handler that checks
// whether a command would be allowed for one host config without running it.
func (a *AegisServer) checkTool(cfg *config.HostConfig) server.ServerTool {
	return server.ServerTool{
		Tool: mcp.NewTool(
			checkToolNameForAlias(cfg.Alias),
			a.commandToolOptions(cfg, a.checkToolDescription(cfg), checkCommandDescription, checkToolAnnotationOptions())...,
		),
		Handler: a.makeCheckHandler(cfg.Alias),
	}
}

// requestTool builds the live MCP tool definition and handler that files a
// rule request for a command refused by the host's allow list.  A host with
// stealth mode does not get this tool.
func (a *AegisServer) requestTool(cfg *config.HostConfig) server.ServerTool {
	return server.ServerTool{
		Tool: mcp.NewTool(
			requestToolNameForAlias(cfg.Alias),
			a.commandToolOptions(cfg, a.requestToolDescription(cfg), requestCommandDescription, requestToolAnnotationOptions())...,
		),
		Handler: a.makeRequestHandler(cfg.Alias),
	}
}

// commandToolOptions builds the schema options shared by the command tool and
// the check tool: description, annotations, and the target host, command and
// reason arguments.
func (a *AegisServer) commandToolOptions(
	cfg *config.HostConfig,
	description string,
	commandDescription string,
	annotations []mcp.ToolOption,
) []mcp.ToolOption {
	toolOptions := []mcp.ToolOption{
		mcp.WithDescription(description),
	}
	toolOptions = append(toolOptions, annotations...)
	if cfg.ConfigType == config.ConfigTypeDynamic {
		toolOptions = append(toolOptions, mcp.WithString(
			"host",
			mcp.Required(),
			mcp.Description(
				"The SSH target hostname or IP address for this request. The configured credentials and rule profile are still enforced.",
			),
		))
	}
	toolOptions = append(toolOptions, mcp.WithString(
		"command",
		mcp.Required(),
		mcp.Description(commandDescription),
	))
	toolOptions = append(toolOptions, reasonToolOption(cfg))
	return toolOptions
}

// hostCommandDescription describes the command argument of the command tool.
const hostCommandDescription = "The command to execute on the remote host. Aegis parses it into argv, validates the executable and arguments, then executes a normalized shell-safe form. Pipes through safe text filters like grep/head/tail are supported. Redirects, chaining, and command substitution are intentionally blocked."

// checkCommandDescription describes the command argument of the check tool.
const checkCommandDescription = "The command text to check against the host's rule profile. It is parsed and validated exactly as a real call would, and nothing is executed."

// requestCommandDescription describes the command argument of the rule
// request tool.
const requestCommandDescription = "The command text that was refused because it matches no allow-list entry on this host. The gateway parses it, derives the proposed rule itself and stores one bounded pending request; nothing is executed and no SSH connection is opened."

// applyToolChanges pushes added, changed and removed host configs into the live
// MCP tool list so clients receive tools/list_changed notifications.
func (a *AegisServer) applyToolChanges(
	previous map[string]*config.HostConfig,
	cfgs []*config.HostConfig,
	removed []string,
) {
	changedTools := a.changedHostTools(previous, cfgs)
	if len(changedTools) > 0 {
		a.mcpSrv.AddTools(changedTools...)
	}
	a.removeHostTools(removed)
}

func (a *AegisServer) changedHostTools(
	previous map[string]*config.HostConfig,
	cfgs []*config.HostConfig,
) []server.ServerTool {
	changed := make([]server.ServerTool, 0)
	for _, cfg := range cfgs {
		old, exists := previous[cfg.Alias]
		if exists && !toolDefinitionChanged(old, cfg) {
			continue
		}
		changed = append(changed, a.hostTool(cfg), a.checkTool(cfg))
		if cfg.StealthMode {
			if exists {
				a.mcpSrv.DeleteTools(requestToolNameForAlias(cfg.Alias))
			}
		} else {
			changed = append(changed, a.requestTool(cfg))
		}
		if exists {
			logToolEvent("updated", cfg.Alias)
		} else {
			logToolEvent("registered", cfg.Alias)
		}
	}
	return changed
}

func (a *AegisServer) removeHostTools(removed []string) {
	if len(removed) == 0 {
		return
	}
	toolNames := make([]string, 0, len(removed)*3)
	for _, alias := range removed {
		toolNames = append(toolNames,
			toolNameForAlias(alias),
			checkToolNameForAlias(alias),
			requestToolNameForAlias(alias),
		)
	}
	a.mcpSrv.DeleteTools(toolNames...)
	for _, alias := range removed {
		a.logger.System(
			"remove_config:"+alias,
			"SYSTEM",
			"config removed during resync - tool removed from the live tool list",
		)
	}
}

func toolDefinitionChanged(old, next *config.HostConfig) bool {
	return old.ConfigType != next.ConfigType ||
		old.SSHUser != next.SSHUser ||
		old.SSHPort != next.SSHPort ||
		old.HostIP != next.HostIP ||
		old.RuleProfile != next.RuleProfile ||
		old.StealthMode != next.StealthMode ||
		old.RequiresReason() != next.RequiresReason()
}

func logToolEvent(action, alias string) {
	_, _ = fmt.Fprintf(os.Stderr, "[AEGIS] Tool %s: %s\n", action, toolNameForAlias(alias))
}
