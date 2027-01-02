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
	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/limit"
	"aegis-ssh-mcp/internal/rulerequest"
	"aegis-ssh-mcp/internal/rules"
	sshexec "aegis-ssh-mcp/internal/ssh"
	"aegis-ssh-mcp/internal/version"
)

// AegisServer owns the MCP server, the rule engine, the config registry,
// and the file-system watcher.
type AegisServer struct {
	mcpSrv     *server.MCPServer
	ruleEngine *rules.Engine
	logger     *audit.Logger

	// limits counts commands per host and caller key.  It is created with
	// the server and kept across config reloads, so a reload neither resets
	// the per-minute counts nor drops a running command's place.
	limits *limit.Guard

	// refusals writes audit entries and bounds how many refusal records one
	// caller can add for one host.  It is created with the server and kept
	// across config reloads.
	refusals *refusalRecorder

	// ruleRequests keeps the bounded pending rule request list per host.  It
	// is created with the server and kept across config reloads; a removed
	// host's pending requests are dropped.  When the state directory is
	// usable it is shared with the operator's requests command.
	ruleRequests *rulerequest.Store

	// ruleRequestStateDir is the directory holding the shared rule request
	// state file, watched so decision records reach the audit log promptly.
	// It is empty when the store fell back to memory only.
	ruleRequestStateDir string

	watcher    *fsnotify.Watcher
	configsDir string
	rulesDir   string

	// now reads the time used for access end decisions.  It is time.Now in
	// production; tests replace it through setClock with a clock they control.
	now func() time.Time

	// accessEndWarnings remembers the ends warned about since this server
	// started, so each end warns once per start.
	accessEndWarnings *accessEndWarningSet

	mu                sync.RWMutex
	configs           map[string]*config.HostConfig
	keyGrants         map[string]keyGrant
	pathAliases       map[string]string
	sseServers        map[string]http.Handler
	streamableServers map[string]*streamableHostHandler
	sessionAccess     map[string]accessContext
	originPolicy      originPolicy
	httpSrv           *http.Server
	sseCfg            *SSEConfig
	stopCh            chan struct{}
	stopOnce          sync.Once
}

// NewAegisServer builds the full server stack and loads the initial config state.
func NewAegisServer(configsDir, rulesDir string, logger *audit.Logger) (*AegisServer, error) {
	ruleEngine, err := rules.NewEngine(rulesDir)
	if err != nil {
		return nil, fmt.Errorf("rule engine init: %w", err)
	}
	if summary := looseRuleSummary(ruleEngine.AllLooseRules()); summary != "" {
		_, _ = fmt.Fprint(os.Stderr, summary)
	}

	hooks := &server.Hooks{}
	mcpSrv := server.NewMCPServer(
		"Aegis-SSH-MCP",
		version.Version,
		server.WithHooks(hooks),
		server.WithToolCapabilities(true),
	)

	ruleRequests, stateDir := openRuleRequestStore(configsDir, logger)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("create fsnotify watcher: %w", err)
	}
	watchDirs := []string{configsDir, rulesDir}
	if stateDir != "" {
		watchDirs = append(watchDirs, stateDir)
	}
	for _, dir := range watchDirs {
		if err := watcher.Add(dir); err != nil {
			watcher.Close()
			return nil, fmt.Errorf("watch %s: %w", dir, err)
		}
	}

	a := &AegisServer{
		mcpSrv:              mcpSrv,
		ruleEngine:          ruleEngine,
		logger:              logger,
		limits:              limit.NewGuard(nil),
		refusals:            newRefusalRecorder(nil),
		ruleRequests:        ruleRequests,
		ruleRequestStateDir: stateDir,
		watcher:             watcher,
		configsDir:          configsDir,
		rulesDir:            rulesDir,
		now:                 time.Now,
		accessEndWarnings:   newAccessEndWarningSet(),
		configs:             make(map[string]*config.HostConfig),
		keyGrants:           make(map[string]keyGrant),
		pathAliases:         make(map[string]string),
		sseServers:          make(map[string]http.Handler),
		streamableServers:   make(map[string]*streamableHostHandler),
		sessionAccess:       make(map[string]accessContext),
		stopCh:              make(chan struct{}),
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
		if !isSSESessionContext(ctx) {
			return
		}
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
	a.flushRuleRequestDecisions()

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
		a.stopStreamableHandlers()
		a.mu.RLock()
		httpSrv := a.httpSrv
		a.mu.RUnlock()
		if httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(ctx)
		}
		a.refusals.Flush(a.logger)
		a.flushRuleRequestDecisions()
		_ = a.watcher.Close()
	})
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

// checkToolDescription is the description of the per-host check tool.  It
// states that the answer comes from the same parser and rule profile as a
// real call, that nothing is opened or resolved, and that an allowed answer
// is not a permit.
func (a *AegisServer) checkToolDescription(cfg *config.HostConfig) string {
	if cfg.ConfigType == config.ConfigTypeDynamic {
		return fmt.Sprintf(
			"[Aegis] Check whether a command would be allowed on a caller-provided SSH host using dynamic profile %q (%s@<host>:%d) and rule profile %q. The same parser and rule profile as a real call decide the answer, but no SSH connection is opened, no name is resolved and nothing runs. An allowed answer is not a permit: the command tool checks the command again in full before running it.",
			cfg.Alias,
			cfg.SSHUser,
			cfg.SSHPort,
			cfg.RuleProfile,
		)
	}

	return fmt.Sprintf(
		"[Aegis] Check whether a command would be allowed on host %q (%s@%s:%d) under rule profile %q. The same parser and rule profile as a real call decide the answer, but no SSH connection is opened, no name is resolved and nothing runs. An allowed answer is not a permit: the command tool checks the command again in full before running it.",
		cfg.Alias,
		cfg.SSHUser,
		cfg.HostIP,
		cfg.SSHPort,
		cfg.RuleProfile,
	)
}

// requestToolDescription is the description of the per-host rule request
// tool.  It states that only a refusal from matching no allow-list entry can
// be requested, that the gateway derives the proposed rule, that the answer
// carries only a request ID, and that nothing is opened or run.
func (a *AegisServer) requestToolDescription(cfg *config.HostConfig) string {
	if cfg.ConfigType == config.ConfigTypeDynamic {
		return fmt.Sprintf(
			"[Aegis] File a rule request on a caller-provided SSH host using dynamic profile %q (%s@<host>:%d) and rule profile %q for a command refused because it matches no allow-list entry. The gateway derives the proposed rule from the command; the agent supplies no rule. The answer names only the request ID. No SSH connection is opened, no name is resolved and nothing runs.",
			cfg.Alias,
			cfg.SSHUser,
			cfg.SSHPort,
			cfg.RuleProfile,
		)
	}

	return fmt.Sprintf(
		"[Aegis] File a rule request on host %q (%s@%s:%d) under rule profile %q for a command refused because it matches no allow-list entry. The gateway derives the proposed rule from the command; the agent supplies no rule. The answer names only the request ID. No SSH connection is opened, no name is resolved and nothing runs.",
		cfg.Alias,
		cfg.SSHUser,
		cfg.HostIP,
		cfg.SSHPort,
		cfg.RuleProfile,
	)
}

// syncConfigs rescans the configs directory and applies any adds, updates,
// or removals to the in-memory registry and the MCP tool list.
func (a *AegisServer) syncConfigs() error {
	cfgs, err := config.ScanConfigDir(a.configsDir)
	if err != nil {
		return err
	}

	keyGrants, pathAliases, err := buildHostAccessState(cfgs)
	if err != nil {
		return err
	}

	a.mu.Lock()
	previous := copyHostConfigs(a.configs)
	removed := a.applyConfigState(cfgs, keyGrants, pathAliases)
	a.mu.Unlock()

	a.closeStreamableHosts(removed)
	a.applyToolChanges(previous, cfgs, removed)
	activeHosts := make(map[string]bool, len(cfgs))
	for _, cfg := range cfgs {
		activeHosts[cfg.Alias] = true
	}
	if err := a.ruleRequests.RetainHosts(activeHosts); err != nil {
		a.logger.System("sync_configs", "ERROR", "rule request state: "+err.Error())
	}
	a.warnUnredactedCommandLogging(cfgs)
	a.warnUpcomingAccessEnds()
	return nil
}

func copyHostConfigs(configs map[string]*config.HostConfig) map[string]*config.HostConfig {
	out := make(map[string]*config.HostConfig, len(configs))
	for alias, cfg := range configs {
		out[alias] = cfg
	}
	return out
}

// applyConfigState replaces the live registry with the scanned configs and
// returns the aliases that were removed. The caller holds a.mu.
func (a *AegisServer) applyConfigState(
	cfgs []*config.HostConfig,
	keyGrants map[string]keyGrant,
	pathAliases map[string]string,
) []string {
	desired := make(map[string]*config.HostConfig, len(cfgs))
	for _, cfg := range cfgs {
		desired[cfg.Alias] = cfg
	}

	removed := make([]string, 0)
	for alias := range a.configs {
		if _, keep := desired[alias]; keep {
			continue
		}
		delete(a.configs, alias)
		delete(a.sseServers, alias)
		removed = append(removed, alias)
	}
	for alias, cfg := range desired {
		a.configs[alias] = cfg
	}
	a.keyGrants = keyGrants
	a.pathAliases = pathAliases
	return removed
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
	toolOptions := []mcp.ToolOption{
		mcp.WithDescription(
			"[Aegis] Returns the current status of the Aegis-SSH-MCP gateway: number of registered hosts, active rule profiles, and server uptime. No SSH connection is made.",
		),
	}
	toolOptions = append(toolOptions, statusToolAnnotationOptions()...)
	tool := mcp.NewTool("aegis_status", toolOptions...)

	start := time.Now()
	a.mcpSrv.AddTool(tool, func(ctx context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		a.mu.RLock()
		aliases := make([]string, 0, len(a.configs))
		for alias := range a.configs {
			aliases = append(aliases, alias)
		}
		a.mu.RUnlock()

		msg := statusMessage(start, visibleAliasesForContext(ctx, aliases), a.ruleEngine.ProfileNames())
		return mcp.NewToolResultText(msg), nil
	})
}

// statusMessage assembles the aegis_status answer. The version line reads the
// build version from the version package so it always matches the start banner
// and the initialize serverInfo.
func statusMessage(start time.Time, visibleAliases []string, profiles []string) string {
	visibleLabel := strings.Join(visibleAliases, ", ")
	if visibleLabel == "" {
		visibleLabel = "none"
	}

	return fmt.Sprintf(
		"Aegis-SSH-MCP %s\n"+
			"Uptime        : %s\n"+
			"Hosts         : %d (%s)\n"+
			"Rule profiles : %v\n",
		version.Version,
		time.Since(start).Round(time.Second),
		len(visibleAliases),
		visibleLabel,
		profiles,
	)
}

func (a *AegisServer) aliasForAPIKey(key string) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	grant, ok := a.keyGrants[key]
	return grant.alias, ok
}

// runWatcher processes fsnotify events and reacts to config and rule changes.
// It also looks for access ends that came within the warning lead while the
// gateway runs, so an end that was still far away when the config loaded is
// announced too.
func (a *AegisServer) runWatcher() {
	ticker := time.NewTicker(accessEndWarningInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.stopCh:
			return
		case <-ticker.C:
			a.warnUpcomingAccessEnds()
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
	base := filepath.Base(event.Name)
	isStateFile := a.ruleRequestStateDir != "" &&
		base == rulerequest.StateFileName &&
		filepath.Clean(filepath.Dir(event.Name)) == filepath.Clean(a.ruleRequestStateDir)
	if filepath.Ext(event.Name) != ".json" && !isStateFile {
		return
	}

	if event.Has(fsnotify.Create) || event.Has(fsnotify.Write) {
		time.Sleep(50 * time.Millisecond)
	}
	if isStateFile {
		a.flushRuleRequestDecisions()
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

// openRuleRequestStore opens the shared rule request state file beside the
// configs directory.  When the state directory cannot be prepared the server
// keeps working with an in-memory list and says so, because existing
// installations may run without a writable state mount.
func openRuleRequestStore(configsDir string, logger *audit.Logger) (*rulerequest.Store, string) {
	stateDir := rulerequest.ResolveStateDir(configsDir)
	store, err := rulerequest.Open(filepath.Join(stateDir, rulerequest.StateFileName))
	if err == nil {
		return store, stateDir
	}
	reason := fmt.Sprintf(
		"rule request state file in %s is unavailable: %v; pending requests are kept in memory only and the operator requests command cannot see them",
		stateDir, err,
	)
	_, _ = fmt.Fprintf(os.Stderr, "[AEGIS] WARNING: %s\n", reason)
	logger.System("rule_request_state", "ERROR", reason)
	return rulerequest.NewStore(), ""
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

func checkToolNameForAlias(alias string) string {
	return "aegis_check_" + sanitizeAlias(alias)
}

func requestToolNameForAlias(alias string) string {
	return "aegis_request_" + sanitizeAlias(alias)
}

func toolVisibleForContext(ctx context.Context, toolName string) bool {
	if toolName == "aegis_status" {
		return true
	}

	access, ok := accessFromContext(ctx)
	if !ok {
		return true
	}

	return toolName == toolNameForAlias(access.Alias) ||
		toolName == checkToolNameForAlias(access.Alias) ||
		toolName == requestToolNameForAlias(access.Alias)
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
		fmt.Fprintf(&sb, "\n[exit code: %d]", r.ExitCode)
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
