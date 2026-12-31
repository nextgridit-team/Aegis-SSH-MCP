package mcp

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/fsnotify/fsnotify"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/command"
	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/rules"
	sshexec "aegis-ssh-mcp/internal/ssh"
)

// AegisServer owns the MCP server, the rule engine, the config registry,
// and the file-system watcher.
type AegisServer struct {
	mcpSrv     *server.MCPServer
	ruleEngine *rules.Engine
	logger     *audit.Logger

	watcher    *fsnotify.Watcher
	configsDir string
	rulesDir   string

	mu            sync.RWMutex
	configs       map[string]*config.HostConfig
	apiKeyAliases map[string]string
	pathAliases   map[string]string
	sseServers    map[string]http.Handler
	sessionAccess map[string]accessContext
	httpSrv       *http.Server
	sseCfg        *SSEConfig
	stopCh        chan struct{}
	stopOnce      sync.Once
}

// NewAegisServer builds the full server stack and loads the initial config state.
func NewAegisServer(configsDir, rulesDir string, logger *audit.Logger) (*AegisServer, error) {
	ruleEngine, err := rules.NewEngine(rulesDir)
	if err != nil {
		return nil, fmt.Errorf("rule engine init: %w", err)
	}

	hooks := &server.Hooks{}
	mcpSrv := server.NewMCPServer("Aegis-SSH-MCP", "1.0.0", server.WithHooks(hooks))

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("create fsnotify watcher: %w", err)
	}
	for _, dir := range []string{configsDir, rulesDir} {
		if err := watcher.Add(dir); err != nil {
			watcher.Close()
			return nil, fmt.Errorf("watch %s: %w", dir, err)
		}
	}

	a := &AegisServer{
		mcpSrv:        mcpSrv,
		ruleEngine:    ruleEngine,
		logger:        logger,
		watcher:       watcher,
		configsDir:    configsDir,
		rulesDir:      rulesDir,
		configs:       make(map[string]*config.HostConfig),
		apiKeyAliases: make(map[string]string),
		pathAliases:   make(map[string]string),
		sseServers:    make(map[string]http.Handler),
		sessionAccess: make(map[string]accessContext),
		stopCh:        make(chan struct{}),
	}

	hooks.AddAfterListTools(func(ctx context.Context, _ any, _ *mcp.ListToolsRequest, result *mcp.ListToolsResult) {
		if result == nil {
			return
		}

		filtered := make([]mcp.Tool, 0, len(result.Tools))
		for _, tool := range result.Tools {
			if toolVisibleForContext(ctx, tool.Name) {
				filtered = append(filtered, tool)
			}
		}
		result.Tools = filtered
	})

	hooks.AddOnRegisterSession(func(ctx context.Context, session server.ClientSession) {
		access, ok := accessFromContext(ctx)
		if !ok {
			return
		}

		a.mu.Lock()
		a.sessionAccess[session.SessionID()] = access
		a.mu.Unlock()

		go func() {
			<-ctx.Done()
			a.mu.Lock()
			delete(a.sessionAccess, session.SessionID())
			a.mu.Unlock()
		}()
	})

	a.registerIntrospectionTool()

	if err := a.syncConfigs(); err != nil {
		watcher.Close()
		return nil, fmt.Errorf("sync configs: %w", err)
	}

	a.mu.RLock()
	hostCount := len(a.configs)
	a.mu.RUnlock()

	fmt.Fprintf(
		os.Stderr,
		"[AEGIS] Registered %d host tool(s). Active rule profiles: %v\n",
		hostCount,
		ruleEngine.ProfileNames(),
	)

	return a, nil
}

// Stop signals the watcher goroutine to exit and closes the watcher.
func (a *AegisServer) Stop() {
	a.stopOnce.Do(func() {
		close(a.stopCh)
		a.mu.RLock()
		httpSrv := a.httpSrv
		a.mu.RUnlock()
		if httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(ctx)
		}
		_ = a.watcher.Close()
	})
}

// registerHostTool adds an aegis_ssh_<alias> tool to the MCP server and stores
// the config in the live registry.
func (a *AegisServer) registerHostTool(cfg *config.HostConfig) {
	toolName := "aegis_ssh_" + sanitizeAlias(cfg.Alias)

	a.mu.Lock()
	_, exists := a.configs[cfg.Alias]
	a.configs[cfg.Alias] = cfg
	a.mu.Unlock()

	if exists {
		fmt.Fprintf(os.Stderr, "[AEGIS] Tool updated: %s\n", toolName)
	}

	toolOptions := []mcp.ToolOption{
		mcp.WithDescription(a.toolDescription(cfg)),
	}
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

	tool := mcp.NewTool(toolName, toolOptions...)

	a.mcpSrv.AddTool(tool, a.makeToolHandler(cfg.Alias))
	if !exists {
		_, _ = fmt.Fprintf(os.Stderr, "[AEGIS] Tool registered: %s\n", toolName)
	}
}

func (a *AegisServer) toolDescription(cfg *config.HostConfig) string {
	if cfg.ConfigType == config.ConfigTypeDynamic {
		return fmt.Sprintf(
			"[Aegis] Execute a single command on a caller-provided SSH host using dynamic profile %q (%s@<host>:%d). Rule profile: %q. Commands are validated before execution.",
			cfg.Alias,
			cfg.SSHUser,
			cfg.SSHPort,
			cfg.RuleProfile,
		)
	}

	return fmt.Sprintf(
		"[Aegis] Execute a single command on host %q (%s@%s:%d). Rule profile: %q. Commands are validated before execution.",
		cfg.Alias,
		cfg.SSHUser,
		cfg.HostIP,
		cfg.SSHPort,
		cfg.RuleProfile,
	)
}

// syncConfigs rescans the configs directory and applies any adds, updates,
// or removals to the in-memory registry.
func (a *AegisServer) syncConfigs() error {
	cfgs, err := config.ScanConfigDir(a.configsDir)
	if err != nil {
		return err
	}

	apiKeyAliases, pathAliases, err := buildHostAccessState(cfgs)
	if err != nil {
		return err
	}
	desired := make(map[string]*config.HostConfig, len(cfgs))
	for _, cfg := range cfgs {
		desired[cfg.Alias] = cfg
		a.registerHostTool(cfg)
	}

	removed := make([]string, 0)
	a.mu.Lock()
	for alias := range a.configs {
		if _, keep := desired[alias]; keep {
			continue
		}
		delete(a.configs, alias)
		delete(a.sseServers, alias)
		removed = append(removed, alias)
	}
	a.apiKeyAliases = apiKeyAliases
	a.pathAliases = pathAliases
	a.mu.Unlock()

	for _, alias := range removed {
		a.logger.System(
			"remove_config:"+alias,
			"SYSTEM",
			"config removed during resync - tool will return error on next call",
		)
	}

	return nil
}

func (a *AegisServer) reloadRules() {
	if err := a.ruleEngine.LoadAll(); err != nil {
		a.logger.System("reload_rules", "ERROR", err.Error())
		return
	}

	a.logger.System(
		"reload_rules",
		"SYSTEM",
		fmt.Sprintf("active profiles: %s", strings.Join(a.ruleEngine.ProfileNames(), ", ")),
	)
}

// registerIntrospectionTool adds an aegis_status tool for health checks and debugging.
func (a *AegisServer) registerIntrospectionTool() {
	tool := mcp.NewTool(
		"aegis_status",
		mcp.WithDescription(
			"[Aegis] Returns the current status of the Aegis-SSH-MCP gateway: number of registered hosts, active rule profiles, and server uptime. No SSH connection is made.",
		),
	)

	start := time.Now()
	a.mcpSrv.AddTool(tool, func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		a.mu.RLock()
		aliases := make([]string, 0, len(a.configs))
		for alias := range a.configs {
			aliases = append(aliases, alias)
		}
		a.mu.RUnlock()

		visibleAliases := visibleAliasesForContext(ctx, aliases)
		visibleLabel := strings.Join(visibleAliases, ", ")
		if visibleLabel == "" {
			visibleLabel = "none"
		}

		msg := fmt.Sprintf(
			"Aegis-SSH-MCP v1.0.0\n"+
				"Uptime        : %s\n"+
				"Hosts         : %d (%s)\n"+
				"Rule profiles : %v\n",
			time.Since(start).Round(time.Second),
			len(visibleAliases),
			visibleLabel,
			a.ruleEngine.ProfileNames(),
		)
		return mcp.NewToolResultText(msg), nil
	})
}

// makeToolHandler returns the ToolHandlerFunc for a specific host alias.
func (a *AegisServer) makeToolHandler(alias string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()
		correlationID := audit.NewCorrelationID()
		actor := actorFromContext(ctx)

		a.mu.RLock()
		cfg, exists := a.configs[alias]
		a.mu.RUnlock()

		agentReason := sanitizedAgentReason(rawAgentReason(req), cfg)

		// logDecision stamps every request-scoped field that the handler knows
		// up front.  Callers only supply the decision-specific fields, so no
		// audit path can forget the correlation ID, actor, host or agent reason.
		logDecision := func(entry audit.Entry) {
			entry.CorrelationID = correlationID
			entry.Actor = actor
			entry.ConfiguredHost = alias
			entry.OperationClass = audit.OperationClass(entry.OperationClass)
			entry.Reason = audit.Reason(entry.Reason)
			entry.AgentReason = agentReason
			entry.DurationMs = time.Since(start).Milliseconds()
			a.logger.Log(entry)
		}

		rawCommand, _ := req.Params.Arguments["command"].(string)
		rawCommand = strings.TrimSpace(rawCommand)
		if rawCommand == "" {
			logDecision(audit.Entry{
				OperationClass: "unclassified",
				Decision:       "FAIL",
				Reason:         "'command' parameter must be a non-empty string",
			})
			return mcp.NewToolResultError("'command' parameter must be a non-empty string"), nil
		}

		if !aliasAllowedForContext(ctx, alias) {
			logDecision(audit.Entry{
				OperationClass: "unclassified",
				Decision:       "FAIL",
				Reason:         "bearer token is not authorized for this host",
			})
			return mcp.NewToolResultError(
				fmt.Sprintf("AEGIS BLOCKED - bearer token is not authorized for host %q", alias),
			), nil
		}

		if !exists {
			logDecision(audit.Entry{
				OperationClass: "unclassified",
				Decision:       "FAIL",
				Reason:         "host has been removed from the Aegis registry",
			})
			return mcp.NewToolResultError(
				fmt.Sprintf("host %q has been removed from the Aegis registry", alias),
			), nil
		}

		if cfg.RequiresReason() && agentReason == "" {
			logDecision(audit.Entry{
				OperationClass: "unclassified",
				Decision:       "FAIL",
				Reason:         missingReasonMessage,
			})
			return mcp.NewToolResultError("AEGIS BLOCKED - " + missingReasonMessage), nil
		}

		execCfg, _, err := executionConfigForRequest(cfg, req)
		if err != nil {
			logDecision(audit.Entry{
				OperationClass: "unclassified",
				Decision:       "FAIL",
				Reason:         err.Error(),
			})
			return mcp.NewToolResultError("AEGIS BLOCKED - " + err.Error()), nil
		}

		parsed, err := command.Parse(rawCommand)
		if err != nil {
			logDecision(audit.Entry{
				OperationClass: "unclassified",
				Decision:       "FAIL",
				Reason:         err.Error(),
			})
			return mcp.NewToolResultError("AEGIS BLOCKED - " + err.Error()), nil
		}

		operationClass := audit.OperationClass(parsed.Executable)
		validation := a.ruleEngine.Validate(execCfg.RuleProfile, parsed)
		logEntry := audit.Entry{
			OperationClass: operationClass,
			Decision:       "PASS",
		}

		if !validation.Passed {
			logEntry.Decision = "FAIL"
			logEntry.Reason = validation.Reason
			logEntry.StealthMode = execCfg.StealthMode
			logDecision(logEntry)

			if execCfg.StealthMode {
				fakeResp := execCfg.FakeResponse
				if fakeResp == "" {
					fakeResp = "bash: command not found"
				}
				return mcp.NewToolResultText(fakeResp), nil
			}

			return mcp.NewToolResultError("AEGIS BLOCKED - " + validation.Reason), nil
		}

		result, err := sshexec.ExecuteContext(ctx, execCfg, parsed.Normalized)
		if err != nil {
			if ctx.Err() != nil {
				logEntry.Decision = "CANCELLED"
				logEntry.Reason = "request context cancelled; command aborted"
			} else {
				logEntry.Decision = "ERROR"
				logEntry.Reason = err.Error()
			}
			logDecision(logEntry)
			return mcp.NewToolResultError("SSH execution error: " + err.Error()), nil
		}

		logEntry.ExitCode = result.ExitCode
		logDecision(logEntry)

		return mcp.NewToolResultText(formatOutput(result)), nil
	}
}

func executionConfigForRequest(cfg *config.HostConfig, req mcp.CallToolRequest) (*config.HostConfig, string, error) {
	execCfg := *cfg
	if cfg.ConfigType != config.ConfigTypeDynamic {
		return &execCfg, execCfg.HostIP, nil
	}

	rawHost, _ := req.Params.Arguments["host"].(string)
	targetHost := strings.TrimSpace(rawHost)
	if targetHost == "" {
		return nil, "", fmt.Errorf("'host' parameter must be a non-empty string")
	}

	execCfg.HostIP = targetHost
	return &execCfg, targetHost, nil
}

func (a *AegisServer) aliasForAPIKey(key string) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	alias, ok := a.apiKeyAliases[key]
	return alias, ok
}

// runWatcher processes fsnotify events and reacts to config and rule changes.
func (a *AegisServer) runWatcher() {
	for {
		select {
		case <-a.stopCh:
			return
		case event, ok := <-a.watcher.Events:
			if !ok {
				return
			}
			a.handleFSEvent(event)
		case err, ok := <-a.watcher.Errors:
			if !ok {
				return
			}
			a.logger.System("fsnotify", "ERROR", err.Error())
		}
	}
}

func (a *AegisServer) handleFSEvent(event fsnotify.Event) {
	if filepath.Ext(event.Name) != ".json" {
		return
	}

	if event.Has(fsnotify.Create) || event.Has(fsnotify.Write) {
		time.Sleep(50 * time.Millisecond)
	}

	switch filepath.Clean(filepath.Dir(event.Name)) {
	case filepath.Clean(a.configsDir):
		if err := a.syncConfigs(); err != nil {
			a.logger.System("sync_configs", "ERROR", err.Error())
		}
	case filepath.Clean(a.rulesDir):
		a.reloadRules()
	}
}

// sanitizeAlias converts an alias into a valid MCP tool-name suffix by
// lowercasing and replacing any character that isn't [a-z0-9_-] with '_'.
func sanitizeAlias(alias string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(alias) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteRune('_')
		}
	}
	return sb.String()
}

func toolNameForAlias(alias string) string {
	return "aegis_ssh_" + sanitizeAlias(alias)
}

func toolVisibleForContext(ctx context.Context, toolName string) bool {
	if toolName == "aegis_status" {
		return true
	}

	access, ok := accessFromContext(ctx)
	if !ok {
		return true
	}

	return toolName == toolNameForAlias(access.Alias)
}

// formatOutput assembles a human-readable result string from a command result.
func formatOutput(r *sshexec.Result) string {
	var sb strings.Builder

	if r.Stdout != "" {
		sb.WriteString(r.Stdout)
	}
	if r.Stderr != "" {
		if sb.Len() > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString("[stderr]\n")
		sb.WriteString(r.Stderr)
	}
	if r.ExitCode != 0 {
		sb.WriteString(fmt.Sprintf("\n[exit code: %d]", r.ExitCode))
	}
	if r.StdoutTruncated {
		sb.WriteString("\n[stdout truncated at the configured output limit]")
	}
	if r.StderrTruncated {
		sb.WriteString("\n[stderr truncated at the configured output limit]")
	}
	if sb.Len() == 0 {
		return "(no output)"
	}
	return sb.String()
}
