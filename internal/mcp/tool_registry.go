package mcp

import (
	"fmt"
	"os"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"aegis-ssh-mcp/internal/config"
)

// hostTool builds the live MCP tool definition and handler for one host config.
func (a *AegisServer) hostTool(cfg *config.HostConfig) server.ServerTool {
	toolOptions := []mcp.ToolOption{
		mcp.WithDescription(a.toolDescription(cfg)),
	}
	toolOptions = append(toolOptions, hostToolAnnotationOptions()...)
	if cfg.ConfigType == config.ConfigTypeDynamic {
		toolOptions = append(toolOptions, mcp.WithString(
			"host",
			mcp.Required(),
			mcp.Description(
				"The SSH target hostname or IP address to connect to for this request. The configured credentials and rule profile are still enforced.",
			),
		))
	}
	toolOptions = append(toolOptions, mcp.WithString(
		"command",
		mcp.Required(),
		mcp.Description(
			"The command to execute on the remote host. Aegis parses it into argv, validates the executable and arguments, then executes a normalized shell-safe form. Pipes through safe text filters like grep/head/tail are supported. Redirects, chaining, and command substitution are intentionally blocked.",
		),
	))
	toolOptions = append(toolOptions, reasonToolOption(cfg))

	return server.ServerTool{
		Tool:    mcp.NewTool(toolNameForAlias(cfg.Alias), toolOptions...),
		Handler: a.makeToolHandler(cfg.Alias),
	}
}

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
		changed = append(changed, a.hostTool(cfg))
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
	toolNames := make([]string, 0, len(removed))
	for _, alias := range removed {
		toolNames = append(toolNames, toolNameForAlias(alias))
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
		old.RequiresReason() != next.RequiresReason()
}

func logToolEvent(action, alias string) {
	_, _ = fmt.Fprintf(os.Stderr, "[AEGIS] Tool %s: %s\n", action, toolNameForAlias(alias))
}
