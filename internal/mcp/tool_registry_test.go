package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
)

type recordingSession struct {
	id          string
	initialized atomic.Bool
	notes       chan mcpsdk.JSONRPCNotification
}

func (s *recordingSession) SessionID() string { return s.id }

func (s *recordingSession) Initialize() { s.initialized.Store(true) }

func (s *recordingSession) Initialized() bool { return s.initialized.Load() }

func (s *recordingSession) NotificationChannel() chan<- mcpsdk.JSONRPCNotification {
	return s.notes
}

func openRecordingSession(t *testing.T, srv *AegisServer, id, token, alias string) *recordingSession {
	t.Helper()

	ctx, cancel := context.WithCancel(withAccessContext(context.Background(), token, alias))
	session := &recordingSession{id: id, notes: make(chan mcpsdk.JSONRPCNotification, 16)}
	session.Initialize()
	if err := srv.mcpSrv.RegisterSession(ctx, session); err != nil {
		cancel()
		t.Fatalf("register session: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		srv.mcpSrv.UnregisterSession(context.Background(), id)
	})
	return session
}

func requireToolListChanged(t *testing.T, session *recordingSession) {
	t.Helper()

	select {
	case note := <-session.notes:
		if note.Method != "notifications/tools/list_changed" {
			t.Fatalf("unexpected notification method %q", note.Method)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tools/list_changed notification")
	}
}

func listToolsFor(t *testing.T, srv *AegisServer, token, alias string) []mcpsdk.Tool {
	t.Helper()

	request := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	message := srv.mcpSrv.HandleMessage(withAccessContext(context.Background(), token, alias), request)
	response, ok := message.(mcpsdk.JSONRPCResponse)
	if !ok {
		t.Fatalf("unexpected tools/list response type %T", message)
	}
	result, ok := response.Result.(mcpsdk.ListToolsResult)
	if !ok {
		t.Fatalf("unexpected tools/list result type %T", response.Result)
	}
	return result.Tools
}

func visibleToolNames(t *testing.T, srv *AegisServer, token, alias string) string {
	t.Helper()

	tools := listToolsFor(t, srv, token, alias)
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func findTool(tools []mcpsdk.Tool, name string) (mcpsdk.Tool, bool) {
	for _, tool := range tools {
		if tool.Name == name {
			return tool, true
		}
	}
	return mcpsdk.Tool{}, false
}

func updateConfigFile(t *testing.T, path string, mutate func(map[string]any)) {
	t.Helper()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config %s: %v", path, err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("decode config %s: %v", path, err)
	}
	mutate(cfg)
	updated, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config %s: %v", path, err)
	}
	if err := os.WriteFile(path, updated, 0o600); err != nil {
		t.Fatalf("write config %s: %v", path, err)
	}
}

func addGammaHostConfig(t *testing.T, h *isolationHarness) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(h.server.configsDir, "beta-host.json"))
	if err != nil {
		t.Fatalf("read beta config: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("decode beta config: %v", err)
	}
	cfg["alias"] = "gamma-host"
	cfg["api_keys"] = []string{"token-gamma"}
	updated, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal gamma config: %v", err)
	}
	path := filepath.Join(h.server.configsDir, "gamma-host.json")
	if err := os.WriteFile(path, updated, 0o600); err != nil {
		t.Fatalf("write gamma config: %v", err)
	}
}

func TestRemovedHostDisappearsFromToolListAndClientsAreNotified(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	session := openRecordingSession(t, h.server, "session-remove", "token-alpha", "alpha-host")

	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_check_alpha-host,aegis_request_alpha-host,aegis_ssh_alpha-host,aegis_status" {
		t.Fatalf("unexpected alpha tool list before removal: %q", got)
	}

	if err := os.Remove(filepath.Join(h.server.configsDir, "alpha-host.json")); err != nil {
		t.Fatalf("remove alpha config: %v", err)
	}
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("sync configs: %v", err)
	}
	requireToolListChanged(t, session)

	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_status" {
		t.Fatalf("removed host tool is still listed: %q", got)
	}
	if got := visibleToolNames(t, h.server, "token-beta", "beta-host"); got != "aegis_check_beta-host,aegis_request_beta-host,aegis_ssh_beta-host,aegis_status" {
		t.Fatalf("other host tool list changed after removal: %q", got)
	}
}

func TestChangedHostReplacesToolDescriptionAndArgumentsAndClientsAreNotified(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	session := openRecordingSession(t, h.server, "session-change", "token-beta", "beta-host")

	before, ok := findTool(listToolsFor(t, h.server, "token-beta", "beta-host"), "aegis_ssh_beta-host")
	if !ok {
		t.Fatal("beta host tool is not listed before the change")
	}
	if _, exists := before.InputSchema.Properties["host"]; exists {
		t.Fatal("fixed host tool unexpectedly asks for a host argument")
	}
	if !strings.Contains(before.Description, "operator") {
		t.Fatalf("fixed host description does not name the configured user: %q", before.Description)
	}

	configPath := filepath.Join(h.server.configsDir, "beta-host.json")
	updateConfigFile(t, configPath, func(cfg map[string]any) {
		fingerprint, ok := cfg["host_key_fingerprint"].(string)
		if !ok {
			t.Fatal("beta config has no host_key_fingerprint")
		}
		hostIP, ok := cfg["host_ip"].(string)
		if !ok {
			t.Fatal("beta config has no host_ip")
		}
		cfg["config_type"] = "dynamic"
		delete(cfg, "host_key_fingerprint")
		cfg["pinned_hosts"] = map[string]any{hostIP: fingerprint}
		cfg["ssh_user"] = "changed-operator"
	})
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("sync configs: %v", err)
	}
	requireToolListChanged(t, session)

	after, ok := findTool(listToolsFor(t, h.server, "token-beta", "beta-host"), "aegis_ssh_beta-host")
	if !ok {
		t.Fatal("beta host tool is not listed after the change")
	}
	if after.Description == before.Description || !strings.Contains(after.Description, "changed-operator") {
		t.Fatalf("description was not replaced: before=%q after=%q", before.Description, after.Description)
	}
	if !strings.Contains(after.Description, "dynamic profile") {
		t.Fatalf("description does not reflect the dynamic config: %q", after.Description)
	}
	if _, exists := after.InputSchema.Properties["host"]; !exists {
		t.Fatalf("changed dynamic tool is missing the host argument: %+v", after.InputSchema)
	}

	if got := visibleToolNames(t, h.server, "token-beta", "beta-host"); got != "aegis_check_beta-host,aegis_request_beta-host,aegis_ssh_beta-host,aegis_status" {
		t.Fatalf("beta caller sees an unexpected tool list: %q", got)
	}
	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_check_alpha-host,aegis_request_alpha-host,aegis_ssh_alpha-host,aegis_status" {
		t.Fatalf("alpha caller sees an unexpected tool list: %q", got)
	}
}

func TestAddedHostAppearsInToolListAndClientsAreNotified(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	session := openRecordingSession(t, h.server, "session-add", "token-beta", "beta-host")

	if got := visibleToolNames(t, h.server, "token-beta", "beta-host"); got != "aegis_check_beta-host,aegis_request_beta-host,aegis_ssh_beta-host,aegis_status" {
		t.Fatalf("unexpected beta tool list before adding a host: %q", got)
	}

	addGammaHostConfig(t, h)
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("sync configs: %v", err)
	}
	requireToolListChanged(t, session)

	if got := visibleToolNames(t, h.server, "token-beta", "beta-host"); got != "aegis_check_beta-host,aegis_request_beta-host,aegis_ssh_beta-host,aegis_status" {
		t.Fatalf("existing caller sees the new host tool: %q", got)
	}
	if got := visibleToolNames(t, h.server, "token-alpha", "alpha-host"); got != "aegis_check_alpha-host,aegis_request_alpha-host,aegis_ssh_alpha-host,aegis_status" {
		t.Fatalf("alpha caller sees the new host tool: %q", got)
	}
	if got := visibleToolNames(t, h.server, "token-gamma", "gamma-host"); got != "aegis_check_gamma-host,aegis_request_gamma-host,aegis_ssh_gamma-host,aegis_status" {
		t.Fatalf("new host caller sees an unexpected tool list: %q", got)
	}

	gammaTool, ok := findTool(listToolsFor(t, h.server, "token-gamma", "gamma-host"), "aegis_ssh_gamma-host")
	if !ok {
		t.Fatal("new host tool is not listed")
	}
	if !strings.Contains(gammaTool.Description, "gamma-host") {
		t.Fatalf("new host description does not name the alias: %q", gammaTool.Description)
	}
}
