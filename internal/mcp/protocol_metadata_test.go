package mcp

import (
	"context"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/config"
	"aegis-ssh-mcp/internal/version"
)

const (
	initializeRequestJSON = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"metadata-test","version":"1"}}}`
	toolsListRequestJSON  = `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
)

func decodeJSONRPCMessage(t *testing.T, message any) map[string]any {
	t.Helper()

	raw, err := json.Marshal(message)
	if err != nil {
		t.Fatalf("marshal JSON-RPC message: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("decode JSON-RPC message: %v", err)
	}
	return decoded
}

func responseResult(t *testing.T, response map[string]any) map[string]any {
	t.Helper()

	result, ok := response["result"].(map[string]any)
	if !ok {
		t.Fatalf("JSON-RPC response has no result object: %v", response)
	}
	return result
}

func TestInitializeCapabilitiesArePinned(t *testing.T) {
	oldVersion := version.Version
	version.Version = "probe-stamp-1234"
	defer func() { version.Version = oldVersion }()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	response := decodeJSONRPCMessage(
		t,
		h.server.mcpSrv.HandleMessage(context.Background(), json.RawMessage(initializeRequestJSON)),
	)
	result := responseResult(t, response)

	wantCapabilities := map[string]any{
		"tools": map[string]any{"listChanged": true},
	}
	if !reflect.DeepEqual(result["capabilities"], wantCapabilities) {
		t.Fatalf("unexpected initialize capabilities: got %v want %v", result["capabilities"], wantCapabilities)
	}
	if result["protocolVersion"] != "2024-11-05" {
		t.Fatalf("unexpected negotiated protocol version: %v", result["protocolVersion"])
	}
	serverInfo, ok := result["serverInfo"].(map[string]any)
	if !ok {
		t.Fatalf("initialize result has no serverInfo: %v", result)
	}
	if serverInfo["name"] != "Aegis-SSH-MCP" || serverInfo["version"] != version.Version {
		t.Fatalf("unexpected serverInfo: %v", serverInfo)
	}
}

func initializeRequestJSONForVersion(version string) string {
	if version == "" {
		return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{},"clientInfo":{"name":"metadata-test","version":"1"}}}`
	}
	return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"metadata-test","version":"1"}}}`
}

func TestInitializeProtocolVersionNegotiationIsPinned(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	cases := []struct {
		name        string
		version     string
		wantVersion string
	}{
		{name: "oldest legacy version is echoed", version: "2024-11-05", wantVersion: "2024-11-05"},
		{name: "2025-03-26 is echoed", version: "2025-03-26", wantVersion: "2025-03-26"},
		{name: "newer supported version is echoed", version: "2025-06-18", wantVersion: "2025-06-18"},
		{name: "newest legacy version is echoed", version: "2025-11-25", wantVersion: "2025-11-25"},
		{name: "unknown version falls back to the newest legacy version", version: "2099-01-01", wantVersion: "2025-11-25"},
		{name: "modern version is capped at the newest legacy version", version: "2026-07-28", wantVersion: "2025-11-25"},
		{name: "omitted version falls back to 2025-03-26", version: "", wantVersion: "2025-03-26"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			response := decodeJSONRPCMessage(
				t,
				h.server.mcpSrv.HandleMessage(context.Background(), json.RawMessage(initializeRequestJSONForVersion(tc.version))),
			)
			result := responseResult(t, response)
			if result["protocolVersion"] != tc.wantVersion {
				t.Fatalf("unexpected negotiated protocol version for request %q: got %v want %v", tc.version, result["protocolVersion"], tc.wantVersion)
			}
		})
	}
}

func TestToolsListMetadataIsPinned(t *testing.T) {
	t.Parallel()

	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctx := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	response := decodeJSONRPCMessage(
		t,
		h.server.mcpSrv.HandleMessage(ctx, json.RawMessage(toolsListRequestJSON)),
	)
	result := responseResult(t, response)

	tools := toolsByName(t, result)
	wantNames := []string{"aegis_check_alpha-host", "aegis_request_alpha-host", "aegis_ssh_alpha-host", "aegis_status"}
	gotNames := make([]string, 0, len(tools))
	for name := range tools {
		gotNames = append(gotNames, name)
	}
	sort.Strings(gotNames)
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("unexpected tools/list names: got %v want %v", gotNames, wantNames)
	}

	statusTool := tools["aegis_status"]
	assertToolAnnotations(t, statusTool, map[string]any{
		"readOnlyHint":    true,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   false,
	})
	statusSchema, ok := statusTool["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("aegis_status has no inputSchema object: %v", statusTool)
	}
	wantStatusSchema := map[string]any{
		"type":       "object",
		"properties": map[string]any{},
		"required":   []any{},
	}
	if !reflect.DeepEqual(statusSchema, wantStatusSchema) {
		t.Fatalf("unexpected aegis_status inputSchema: got %v want %v", statusSchema, wantStatusSchema)
	}

	hostTool := tools["aegis_ssh_alpha-host"]
	assertToolAnnotations(t, hostTool, map[string]any{
		"readOnlyHint":    false,
		"destructiveHint": true,
		"idempotentHint":  false,
		"openWorldHint":   true,
	})
	hostSchema, ok := hostTool["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("host tool has no inputSchema object: %v", hostTool)
	}
	if hostSchema["type"] != "object" {
		t.Fatalf("unexpected host inputSchema type: %v", hostSchema["type"])
	}
	if !reflect.DeepEqual(hostSchema["required"], []any{"command", "reason"}) {
		t.Fatalf("unexpected host inputSchema required list: %v", hostSchema["required"])
	}
	properties, ok := hostSchema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("host inputSchema has no properties object: %v", hostSchema)
	}
	if len(properties) != 2 {
		t.Fatalf("fixed host tool exposes unexpected properties: %v", properties)
	}
	commandProperty, ok := properties["command"].(map[string]any)
	if !ok || commandProperty["type"] != "string" {
		t.Fatalf("unexpected command property: %v", properties["command"])
	}
	reasonProperty, ok := properties["reason"].(map[string]any)
	if !ok || reasonProperty["type"] != "string" {
		t.Fatalf("unexpected reason property: %v", properties["reason"])
	}
	description, ok := reasonProperty["description"].(string)
	if !ok || !strings.Contains(description, "must not contain secrets") {
		t.Fatalf("reason property description does not warn about secrets: %q", description)
	}

	checkTool := tools["aegis_check_alpha-host"]
	assertToolAnnotations(t, checkTool, map[string]any{
		"readOnlyHint":    true,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   false,
	})
	checkSchema, ok := checkTool["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("check tool has no inputSchema object: %v", checkTool)
	}
	if !reflect.DeepEqual(checkSchema["required"], []any{"command", "reason"}) {
		t.Fatalf("unexpected check inputSchema required list: %v", checkSchema["required"])
	}
	checkProperties, ok := checkSchema["properties"].(map[string]any)
	if !ok || len(checkProperties) != 2 {
		t.Fatalf("fixed host check tool exposes unexpected properties: %v", checkProperties)
	}
	if _, ok := checkProperties["command"]; !ok {
		t.Fatalf("check tool has no command property: %v", checkProperties)
	}
	if _, ok := checkProperties["reason"]; !ok {
		t.Fatalf("check tool has no reason property: %v", checkProperties)
	}
	checkDescription, ok := checkTool["description"].(string)
	if !ok || !strings.Contains(checkDescription, "no SSH connection is opened") || !strings.Contains(checkDescription, "not a permit") {
		t.Fatalf("check tool description does not state its boundary: %q", checkDescription)
	}
}

func TestDynamicHostToolCarriesHostRiskAnnotations(t *testing.T) {
	t.Parallel()

	srv := &AegisServer{}
	tool := decodeJSONRPCMessage(t, srv.hostTool(&config.HostConfig{
		ConfigType:  config.ConfigTypeDynamic,
		Alias:       "dynamic-host",
		SSHUser:     "operator",
		SSHPort:     22,
		RuleProfile: "test-readonly",
	}).Tool)
	assertToolAnnotations(t, tool, map[string]any{
		"readOnlyHint":    false,
		"destructiveHint": true,
		"idempotentHint":  false,
		"openWorldHint":   true,
	})
	schema, ok := tool["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("dynamic host tool has no inputSchema object: %v", tool)
	}
	if !reflect.DeepEqual(schema["required"], []any{"host", "command", "reason"}) {
		t.Fatalf("unexpected dynamic host required list: %v", schema["required"])
	}

	checkTool := decodeJSONRPCMessage(t, srv.checkTool(&config.HostConfig{
		ConfigType:  config.ConfigTypeDynamic,
		Alias:       "dynamic-host",
		SSHUser:     "operator",
		SSHPort:     22,
		RuleProfile: "test-readonly",
	}).Tool)
	assertToolAnnotations(t, checkTool, map[string]any{
		"readOnlyHint":    true,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   false,
	})
	checkSchema, ok := checkTool["inputSchema"].(map[string]any)
	if !ok {
		t.Fatalf("dynamic check tool has no inputSchema object: %v", checkTool)
	}
	if !reflect.DeepEqual(checkSchema["required"], []any{"host", "command", "reason"}) {
		t.Fatalf("unexpected dynamic check required list: %v", checkSchema["required"])
	}
}

func toolsByName(t *testing.T, result map[string]any) map[string]map[string]any {
	t.Helper()

	rawTools, ok := result["tools"].([]any)
	if !ok {
		t.Fatalf("tools/list result has no tools array: %v", result)
	}
	tools := make(map[string]map[string]any, len(rawTools))
	for _, rawTool := range rawTools {
		tool, ok := rawTool.(map[string]any)
		if !ok {
			t.Fatalf("tool entry is not an object: %v", rawTool)
		}
		name, ok := tool["name"].(string)
		if !ok || name == "" {
			t.Fatalf("tool entry has no name: %v", tool)
		}
		tools[name] = tool
	}
	return tools
}

func assertToolAnnotations(t *testing.T, tool map[string]any, want map[string]any) {
	t.Helper()

	annotations, ok := tool["annotations"].(map[string]any)
	if !ok {
		t.Fatalf("tool has no annotations object: %v", tool)
	}
	if !reflect.DeepEqual(annotations, want) {
		t.Fatalf("unexpected annotations for %v: got %v want %v", tool["name"], annotations, want)
	}
}
