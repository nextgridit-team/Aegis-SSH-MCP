package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
)

type rpcErrorEnvelope struct {
	Message string `json:"message"`
}

type rpcEnvelope struct {
	Result json.RawMessage   `json:"result"`
	Error  *rpcErrorEnvelope `json:"error"`
}

type streamHTTPHeaders struct {
	token     string
	sessionID string
	origin    string
	protocol  string
	accept    string
}

type streamHTTPRequest struct {
	method  string
	target  string
	body    []byte
	headers streamHTTPHeaders
}

type streamHTTPReply struct {
	status int
	body   string
	header http.Header
}

func doStreamHTTP(ctx context.Context, client *http.Client, spec streamHTTPRequest) (streamHTTPReply, error) {
	var reader io.Reader
	if spec.body != nil {
		reader = bytes.NewReader(spec.body)
	}
	req, err := http.NewRequestWithContext(ctx, spec.method, spec.target, reader)
	if err != nil {
		return streamHTTPReply{}, err
	}
	if spec.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if spec.headers.accept != "" {
		req.Header.Set("Accept", spec.headers.accept)
	}
	if spec.headers.origin != "" {
		req.Header.Set("Origin", spec.headers.origin)
	}
	if spec.headers.token != "" {
		req.Header.Set("Authorization", "Bearer "+spec.headers.token)
	}
	if spec.headers.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", spec.headers.sessionID)
	}
	if spec.headers.protocol != "" {
		req.Header.Set("Mcp-Protocol-Version", spec.headers.protocol)
	}
	resp, err := client.Do(req)
	if err != nil {
		return streamHTTPReply{}, err
	}
	data, readErr := io.ReadAll(resp.Body)
	closeErr := resp.Body.Close()
	if readErr != nil {
		return streamHTTPReply{}, readErr
	}
	if closeErr != nil {
		return streamHTTPReply{}, closeErr
	}
	return streamHTTPReply{status: resp.StatusCode, body: string(data), header: resp.Header.Clone()}, nil
}

type streamableTestClient struct {
	httpClient *http.Client
	baseURL    string
	alias      string
	token      string
	sessionID  string
	nextID     int64
}

func (c *streamableTestClient) endpoint() string {
	return c.baseURL + "/mcp/" + c.alias + "/http"
}

func (c *streamableTestClient) protocol() string {
	if c.sessionID == "" {
		return ""
	}
	return "2025-11-25"
}

func (c *streamableTestClient) postBody(ctx context.Context, body []byte) (streamHTTPReply, error) {
	return doStreamHTTP(ctx, c.httpClient, streamHTTPRequest{
		method: http.MethodPost,
		target: c.endpoint(),
		body:   body,
		headers: streamHTTPHeaders{
			token:     c.token,
			sessionID: c.sessionID,
			protocol:  c.protocol(),
			accept:    "application/json, text/event-stream",
		},
	})
}

func (c *streamableTestClient) initialize(ctx context.Context) error {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "external-streamable-test", "version": "1.0"},
		},
	})
	if err != nil {
		return err
	}
	reply, err := c.postBody(ctx, body)
	if err != nil {
		return err
	}
	if reply.status != http.StatusOK {
		return fmt.Errorf("initialize returned HTTP %d: %s", reply.status, reply.body)
	}
	c.sessionID = strings.TrimSpace(reply.header.Get("Mcp-Session-Id"))
	if c.sessionID == "" {
		return fmt.Errorf("initialize response carried no Mcp-Session-Id header")
	}
	result, err := decodeStreamResult(reply)
	if err != nil {
		return fmt.Errorf("initialize reply: %w", err)
	}
	var info struct {
		ServerInfo struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(result, &info); err != nil {
		return fmt.Errorf("decode initialize result: %w", err)
	}
	if info.ServerInfo.Name != "Aegis-SSH-MCP" {
		return fmt.Errorf("unexpected server name %q", info.ServerInfo.Name)
	}

	notify, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if err != nil {
		return err
	}
	notifyReply, err := c.postBody(ctx, notify)
	if err != nil {
		return err
	}
	if notifyReply.status != http.StatusAccepted {
		return fmt.Errorf("notifications/initialized returned HTTP %d: %s", notifyReply.status, notifyReply.body)
	}
	return nil
}

func (c *streamableTestClient) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.nextID++
	payload := map[string]any{"jsonrpc": "2.0", "id": c.nextID, "method": method}
	if params != nil {
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	reply, err := c.postBody(ctx, body)
	if err != nil {
		return nil, err
	}
	if reply.status != http.StatusOK && reply.status != http.StatusAccepted {
		return nil, fmt.Errorf("%s returned HTTP %d: %s", method, reply.status, reply.body)
	}
	return decodeStreamResult(reply)
}

func (c *streamableTestClient) listTools(ctx context.Context) ([]string, error) {
	raw, err := c.rpc(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var result struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(result.Tools))
	for _, tool := range result.Tools {
		names = append(names, tool.Name)
	}
	return names, nil
}

func (c *streamableTestClient) callTool(ctx context.Context, name string, args map[string]any) (*mcpsdk.CallToolResult, error) {
	raw, err := c.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	return mcpsdk.ParseCallToolResult(&raw)
}

func (c *streamableTestClient) endSession(ctx context.Context) error {
	reply, err := doStreamHTTP(ctx, c.httpClient, streamHTTPRequest{
		method: http.MethodDelete,
		target: c.endpoint(),
		headers: streamHTTPHeaders{
			token:     c.token,
			sessionID: c.sessionID,
			protocol:  "2025-11-25",
		},
	})
	if err != nil {
		return err
	}
	if reply.status != http.StatusOK {
		return fmt.Errorf("DELETE session returned HTTP %d: %s", reply.status, reply.body)
	}
	return nil
}

// decodeStreamResult extracts the JSON-RPC result from either a plain JSON
// reply or an SSE reply carrying the response event.
func decodeStreamResult(reply streamHTTPReply) (json.RawMessage, error) {
	if strings.HasPrefix(strings.ToLower(reply.header.Get("Content-Type")), "text/event-stream") {
		var envelope rpcEnvelope
		found := false
		for _, line := range strings.Split(reply.body, "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			var candidate rpcEnvelope
			if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &candidate); err != nil {
				continue
			}
			if candidate.Result != nil || candidate.Error != nil {
				envelope = candidate
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("no JSON-RPC response event in stream: %s", reply.body)
		}
		return envelopeResult(envelope)
	}
	var envelope rpcEnvelope
	if err := json.Unmarshal([]byte(reply.body), &envelope); err != nil {
		return nil, fmt.Errorf("decode JSON-RPC reply %q: %w", reply.body, err)
	}
	return envelopeResult(envelope)
}

func envelopeResult(envelope rpcEnvelope) (json.RawMessage, error) {
	if envelope.Error != nil {
		return nil, fmt.Errorf("JSON-RPC error: %s", envelope.Error.Message)
	}
	if len(envelope.Result) == 0 {
		return nil, fmt.Errorf("JSON-RPC reply carried no result")
	}
	return envelope.Result, nil
}

func newStreamableFixture(t *testing.T, opts harnessOptions, tune func(*SSEConfig)) *sseServerFixture {
	t.Helper()

	h := newIsolationHarness(t, opts)
	addr := freeLoopbackAddr(t)
	client := &http.Client{}
	cfg := SSEConfig{
		Addr:       addr,
		BaseURL:    "http://" + addr,
		BasePath:   "/mcp",
		DisableTLS: true,
	}
	if tune != nil {
		tune(&cfg)
	}
	running := startSSEServer(t, h.server, cfg, client, cfg.BaseURL+"/mcp/alpha-host/http")
	return &sseServerFixture{
		harness: h,
		addr:    addr,
		baseURL: cfg.BaseURL,
		client:  client,
		running: running,
	}
}

func newStreamableClient(fixture *sseServerFixture) *streamableTestClient {
	return &streamableTestClient{
		httpClient: fixture.client,
		baseURL:    fixture.baseURL,
		alias:      "alpha-host",
		token:      "token-alpha",
	}
}

func TestStreamableHTTPTransportEndToEnd(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	client := newStreamableClient(f)
	if err := client.initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	names, err := client.listTools(ctx)
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	if !containsString(names, "aegis_ssh_alpha-host") || !containsString(names, "aegis_check_alpha-host") || !containsString(names, "aegis_request_alpha-host") || !containsString(names, "aegis_status") {
		t.Fatalf("tools/list missing expected tools: %v", names)
	}
	if containsString(names, "aegis_ssh_beta-host") || containsString(names, "aegis_check_beta-host") || containsString(names, "aegis_request_beta-host") || len(names) != 4 {
		t.Fatalf("tools/list leaked another host's tools: %v", names)
	}

	allowed, err := client.callTool(ctx, "aegis_ssh_alpha-host", map[string]any{
		"command": "uptime",
		"reason":  "confirm the host answers before the refused case",
	})
	if err != nil {
		t.Fatalf("allowed tools/call: %v", err)
	}
	if allowed.IsError || !strings.Contains(resultText(t, allowed), "alpha-up") {
		t.Fatalf("allowed call did not return host output: %+v", allowed)
	}

	refused, err := client.callTool(ctx, "aegis_ssh_alpha-host", map[string]any{
		"command": "uptime --bad",
		"reason":  "check that the profile refuses an unexpected operand",
	})
	if err != nil {
		t.Fatalf("refused tools/call: %v", err)
	}
	if !refused.IsError || !strings.Contains(resultText(t, refused), "AEGIS BLOCKED") {
		t.Fatalf("profile-refused command was not blocked: %+v", refused)
	}

	unauthorized, err := client.callTool(ctx, "aegis_ssh_beta-host", map[string]any{
		"command": "uptime",
		"reason":  "check that another host's tool is not reachable",
	})
	if err != nil {
		t.Fatalf("unauthorized tools/call: %v", err)
	}
	if !unauthorized.IsError || !strings.Contains(resultText(t, unauthorized), "not authorized") {
		t.Fatalf("cross-host tool call was not blocked: %+v", unauthorized)
	}

	alphaAuths, alphaExecs := f.harness.alpha.counters()
	betaAuths, betaExecs := f.harness.beta.counters()
	if alphaAuths != 1 || alphaExecs != 1 {
		t.Fatalf("alpha host saw unexpected traffic: auths=%d execs=%d", alphaAuths, alphaExecs)
	}
	if betaAuths != 0 || betaExecs != 0 {
		t.Fatalf("beta host was reached from alpha session: auths=%d execs=%d", betaAuths, betaExecs)
	}

	sessionOnly, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
		method: http.MethodPost,
		target: client.endpoint(),
		body:   []byte(toolsListRequestJSON),
		headers: streamHTTPHeaders{
			sessionID: client.sessionID,
			protocol:  "2025-11-25",
			accept:    "application/json, text/event-stream",
		},
	})
	if err != nil {
		t.Fatalf("session-only request: %v", err)
	}
	if sessionOnly.status != http.StatusUnauthorized || !strings.Contains(sessionOnly.body, "missing bearer token") {
		t.Fatalf("session id alone was accepted: %d %q", sessionOnly.status, sessionOnly.body)
	}
}

func TestStreamableHTTPRejectsWrongAndCrossHostKeys(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	initBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"auth-test","version":"1"}}}`)
	cases := []struct {
		name   string
		path   string
		token  string
		status int
		body   string
		error  string
	}{
		{
			name:   "missing token",
			path:   "/mcp/alpha-host/http",
			status: http.StatusUnauthorized,
			body:   "missing bearer token\n",
			error:  `Bearer realm="aegis-ssh-mcp", error="invalid_request"`,
		},
		{
			name:   "wrong token",
			path:   "/mcp/alpha-host/http",
			token:  "not-a-configured-token",
			status: http.StatusUnauthorized,
			body:   "invalid bearer token\n",
			error:  `Bearer realm="aegis-ssh-mcp", error="invalid_token"`,
		},
		{
			name:   "token of another host",
			path:   "/mcp/alpha-host/http",
			token:  "token-beta",
			status: http.StatusUnauthorized,
			body:   "bearer token is not authorized for this endpoint\n",
			error:  `Bearer realm="aegis-ssh-mcp", error="invalid_token"`,
		},
		{
			name:   "unknown host alias",
			path:   "/mcp/unknown-host/http",
			token:  "token-alpha",
			status: http.StatusUnauthorized,
			body:   "bearer token is not authorized for this endpoint\n",
			error:  `Bearer realm="aegis-ssh-mcp", error="invalid_token"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
				method: http.MethodPost,
				target: f.baseURL + tc.path,
				body:   initBody,
				headers: streamHTTPHeaders{
					token:  tc.token,
					accept: "application/json, text/event-stream",
				},
			})
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			if reply.status != tc.status {
				t.Fatalf("status = %d, want %d (body=%q)", reply.status, tc.status, reply.body)
			}
			if reply.body != tc.body {
				t.Fatalf("body = %q, want %q", reply.body, tc.body)
			}
			if challenge := reply.header.Get("WWW-Authenticate"); challenge != tc.error {
				t.Fatalf("WWW-Authenticate = %q, want %q", challenge, tc.error)
			}
		})
	}

	alphaAuths, alphaExecs := f.harness.alpha.counters()
	betaAuths, betaExecs := f.harness.beta.counters()
	if alphaAuths != 0 || alphaExecs != 0 || betaAuths != 0 || betaExecs != 0 {
		t.Fatalf("rejected requests reached a host: alpha=%d/%d beta=%d/%d", alphaAuths, alphaExecs, betaAuths, betaExecs)
	}
}

func addHostAPIKey(t *testing.T, server *AegisServer, alias, extraToken string) {
	t.Helper()

	path := filepath.Join(server.configsDir, alias+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	keys, ok := cfg["api_keys"].([]any)
	if !ok {
		t.Fatalf("api_keys is not a list in %s", path)
	}
	cfg["api_keys"] = append(keys, extraToken)
	updated, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(path, updated, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
}

func TestStreamableHTTPSessionIsBoundToHostAndCaller(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	addHostAPIKey(t, f.harness.server, "alpha-host", "token-alpha-second")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	alpha := newStreamableClient(f)
	if err := alpha.initialize(ctx); err != nil {
		t.Fatalf("alpha initialize: %v", err)
	}

	requests := []struct {
		name     string
		path     string
		token    string
		session  string
		protocol string
		status   int
		wantBody string
	}{
		{
			name:     "another key of the same host",
			path:     "/mcp/alpha-host/http",
			token:    "token-alpha-second",
			session:  alpha.sessionID,
			protocol: "2025-11-25",
			status:   http.StatusNotFound,
			wantBody: "Invalid session ID",
		},
		{
			name:     "no bearer token with valid session",
			path:     "/mcp/alpha-host/http",
			session:  alpha.sessionID,
			protocol: "2025-11-25",
			status:   http.StatusUnauthorized,
			wantBody: "missing bearer token",
		},
		{
			name:     "other host key with alpha session",
			path:     "/mcp/alpha-host/http",
			token:    "token-beta",
			session:  alpha.sessionID,
			protocol: "2025-11-25",
			status:   http.StatusUnauthorized,
			wantBody: "bearer token is not authorized for this endpoint",
		},
		{
			name:     "alpha session on beta endpoint",
			path:     "/mcp/beta-host/http",
			token:    "token-beta",
			session:  alpha.sessionID,
			protocol: "2025-11-25",
			status:   http.StatusNotFound,
			wantBody: "Invalid session ID",
		},
	}
	for _, tc := range requests {
		t.Run(tc.name, func(t *testing.T) {
			reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
				method: http.MethodPost,
				target: f.baseURL + tc.path,
				body:   []byte(toolsListRequestJSON),
				headers: streamHTTPHeaders{
					token:     tc.token,
					sessionID: tc.session,
					protocol:  tc.protocol,
					accept:    "application/json, text/event-stream",
				},
			})
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			if reply.status != tc.status || !strings.Contains(reply.body, tc.wantBody) {
				t.Fatalf("reply = %d %q, want %d containing %q", reply.status, reply.body, tc.status, tc.wantBody)
			}
		})
	}

	alphaAuths, alphaExecs := f.harness.alpha.counters()
	betaAuths, betaExecs := f.harness.beta.counters()
	if alphaAuths != 0 || alphaExecs != 0 || betaAuths != 0 || betaExecs != 0 {
		t.Fatalf("rejected session requests reached a host: alpha=%d/%d beta=%d/%d", alphaAuths, alphaExecs, betaAuths, betaExecs)
	}

	if err := alpha.endSession(ctx); err != nil {
		t.Fatalf("end session: %v", err)
	}
	if _, err := alpha.listTools(ctx); err == nil {
		t.Fatal("ended session still served tools/list")
	} else if !strings.Contains(err.Error(), "404") && !strings.Contains(strings.ToLower(err.Error()), "invalid session") {
		t.Fatalf("unexpected ended-session error: %v", err)
	}
}

func TestStreamableSessionCannotAuthorizeLegacySSEMessage(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	client := newStreamableClient(f)
	if err := client.initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
		method: http.MethodPost,
		target: f.baseURL + "/mcp/alpha-host/message?sessionId=" + client.sessionID,
		body:   []byte(toolsListRequestJSON),
		headers: streamHTTPHeaders{
			token: "token-alpha",
		},
	})
	if err != nil {
		t.Fatalf("SSE message request: %v", err)
	}
	if reply.status != http.StatusUnauthorized || !strings.Contains(reply.body, "invalid session") {
		t.Fatalf("streamable session authorized an SSE message: %d %q", reply.status, reply.body)
	}
}

func TestStreamableHTTPSessionLimits(t *testing.T) {
	t.Run("session cap", func(t *testing.T) {
		f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, func(cfg *SSEConfig) {
			cfg.MaxStreamableSessions = 2
		})
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		first := newStreamableClient(f)
		second := newStreamableClient(f)
		third := newStreamableClient(f)
		if err := first.initialize(ctx); err != nil {
			t.Fatalf("first initialize: %v", err)
		}
		if err := second.initialize(ctx); err != nil {
			t.Fatalf("second initialize: %v", err)
		}

		refused, err := third.postBody(ctx, []byte(initRequestJSON("2025-11-25")))
		if err != nil {
			t.Fatalf("third initialize request: %v", err)
		}
		if refused.status != http.StatusServiceUnavailable || !strings.Contains(refused.body, "too many sessions") {
			t.Fatalf("third session not refused at the cap: %d %q", refused.status, refused.body)
		}
		if refused.header.Get("Retry-After") == "" {
			t.Fatal("session cap refusal carried no Retry-After header")
		}

		if err := first.endSession(ctx); err != nil {
			t.Fatalf("end first session: %v", err)
		}
		if err := third.initialize(ctx); err != nil {
			t.Fatalf("initialize after freeing a session: %v", err)
		}
	})

	t.Run("idle expiry", func(t *testing.T) {
		f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, func(cfg *SSEConfig) {
			cfg.StreamableSessionIdleTTL = 150 * time.Millisecond
		})
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		client := newStreamableClient(f)
		if err := client.initialize(ctx); err != nil {
			t.Fatalf("initialize: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
		if _, err := client.listTools(ctx); err == nil {
			t.Fatal("idle session still served tools/list after its idle limit")
		}
	})
}

func initRequestJSON(protocolVersion string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + protocolVersion + `","capabilities":{},"clientInfo":{"name":"limit-test","version":"1"}}}`
}

func TestStreamableHTTPRejectsOversizedBody(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	client := newStreamableClient(f)
	oversized := bytes.Repeat([]byte("a"), streamableMaxRequestBodyBytes+1)
	reply, err := client.postBody(ctx, oversized)
	if err != nil {
		t.Fatalf("oversized request: %v", err)
	}
	if reply.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413 (body=%q)", reply.status, reply.body)
	}
	if !strings.Contains(reply.body, "request body exceeds") {
		t.Fatalf("oversized body reply = %q", reply.body)
	}
	if client.sessionID != "" {
		t.Fatalf("oversized initialize unexpectedly created a session: %q", client.sessionID)
	}
}

func TestStreamableHTTPAndSSEOriginValidation(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, func(cfg *SSEConfig) {
		cfg.AllowedOrigins = []string{"https://client.example.com"}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	initBody := []byte(initRequestJSON("2025-11-25"))
	t.Run("no origin header is accepted", func(t *testing.T) {
		reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
			method:  http.MethodPost,
			target:  f.baseURL + "/mcp/alpha-host/http",
			body:    initBody,
			headers: streamHTTPHeaders{token: "token-alpha", accept: "application/json, text/event-stream"},
		})
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if reply.status != http.StatusOK {
			t.Fatalf("request without Origin status = %d: %s", reply.status, reply.body)
		}
	})

	t.Run("configured origin is accepted with CORS headers", func(t *testing.T) {
		reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
			method: http.MethodPost,
			target: f.baseURL + "/mcp/alpha-host/http",
			body:   initBody,
			headers: streamHTTPHeaders{
				token:  "token-alpha",
				origin: "https://client.example.com",
				accept: "application/json, text/event-stream",
			},
		})
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if reply.status != http.StatusOK {
			t.Fatalf("allowed origin status = %d: %s", reply.status, reply.body)
		}
		if got := reply.header.Get("Access-Control-Allow-Origin"); got != "https://client.example.com" {
			t.Fatalf("Access-Control-Allow-Origin = %q", got)
		}
		if !strings.Contains(strings.Join(reply.header.Values("Vary"), ","), "Origin") {
			t.Fatalf("Vary header missing Origin: %v", reply.header.Values("Vary"))
		}
		if !strings.Contains(reply.header.Get("Access-Control-Expose-Headers"), "Mcp-Session-Id") {
			t.Fatalf("exposed headers = %q", reply.header.Get("Access-Control-Expose-Headers"))
		}
	})

	t.Run("base URL origin is accepted", func(t *testing.T) {
		reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
			method: http.MethodPost,
			target: f.baseURL + "/mcp/alpha-host/http",
			body:   initBody,
			headers: streamHTTPHeaders{
				token:  "token-alpha",
				origin: f.baseURL,
				accept: "application/json, text/event-stream",
			},
		})
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if reply.status != http.StatusOK {
			t.Fatalf("base origin status = %d: %s", reply.status, reply.body)
		}
	})

	t.Run("origin casing and default https port normalize", func(t *testing.T) {
		reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
			method: http.MethodPost,
			target: f.baseURL + "/mcp/alpha-host/http",
			body:   initBody,
			headers: streamHTTPHeaders{
				token:  "token-alpha",
				origin: "https://CLIENT.example.com:443",
				accept: "application/json, text/event-stream",
			},
		})
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if reply.status != http.StatusOK {
			t.Fatalf("normalized origin status = %d: %s", reply.status, reply.body)
		}
	})

	refusedOrigins := []string{
		"https://evil.example",
		"https://client.example.com.evil.example",
		"https://client.example.com:8443",
		"http://client.example.com",
		"null",
	}
	for _, origin := range refusedOrigins {
		t.Run("refused origin "+origin, func(t *testing.T) {
			streamReply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
				method:  http.MethodPost,
				target:  f.baseURL + "/mcp/alpha-host/http",
				body:    initBody,
				headers: streamHTTPHeaders{token: "token-alpha", origin: origin, accept: "application/json, text/event-stream"},
			})
			if err != nil {
				t.Fatalf("streamable request: %v", err)
			}
			if streamReply.status != http.StatusForbidden {
				t.Fatalf("streamable origin %q status = %d, want 403", origin, streamReply.status)
			}
			sseReply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
				method:  http.MethodGet,
				target:  f.baseURL + "/mcp/alpha-host/sse",
				headers: streamHTTPHeaders{token: "token-alpha", origin: origin, accept: "text/event-stream"},
			})
			if err != nil {
				t.Fatalf("SSE request: %v", err)
			}
			if sseReply.status != http.StatusForbidden {
				t.Fatalf("SSE origin %q status = %d, want 403", origin, sseReply.status)
			}
		})
	}

	t.Run("preflight from allowed origin", func(t *testing.T) {
		reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
			method:  http.MethodOptions,
			target:  f.baseURL + "/mcp/alpha-host/http",
			headers: streamHTTPHeaders{origin: "https://client.example.com"},
		})
		if err != nil {
			t.Fatalf("preflight: %v", err)
		}
		if reply.status != http.StatusNoContent {
			t.Fatalf("preflight status = %d, want 204", reply.status)
		}
		if got := reply.header.Get("Access-Control-Allow-Origin"); got != "https://client.example.com" {
			t.Fatalf("preflight Access-Control-Allow-Origin = %q", got)
		}
	})

	t.Run("preflight from refused origin", func(t *testing.T) {
		reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
			method:  http.MethodOptions,
			target:  f.baseURL + "/mcp/alpha-host/http",
			headers: streamHTTPHeaders{origin: "https://evil.example"},
		})
		if err != nil {
			t.Fatalf("preflight: %v", err)
		}
		if reply.status != http.StatusForbidden {
			t.Fatalf("refused preflight status = %d, want 403", reply.status)
		}
	})
}

func TestStreamableHTTPOverTLS(t *testing.T) {
	f := newTLSSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	client := newStreamableClient(f)
	if err := client.initialize(ctx); err != nil {
		t.Fatalf("TLS initialize: %v", err)
	}
	names, err := client.listTools(ctx)
	if err != nil {
		t.Fatalf("TLS tools/list: %v", err)
	}
	if !containsString(names, "aegis_ssh_alpha-host") {
		t.Fatalf("TLS tools/list missing alpha tool: %v", names)
	}
}

func TestStreamableHTTPHeldListeningStreamEndsOnShutdown(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	client := newStreamableClient(f)
	initCtx, cancelInit := context.WithTimeout(t.Context(), 5*time.Second)
	if err := client.initialize(initCtx); err != nil {
		cancelInit()
		t.Fatalf("initialize: %v", err)
	}
	cancelInit()

	streamCtx, cancelStream := context.WithCancel(t.Context())
	defer cancelStream()
	opened := make(chan bool, 1)
	go func() {
		req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, client.endpoint(), nil)
		if err != nil {
			opened <- false
			return
		}
		req.Header.Set("Authorization", "Bearer "+client.token)
		req.Header.Set("Mcp-Session-Id", client.sessionID)
		req.Header.Set("Mcp-Protocol-Version", "2025-11-25")
		req.Header.Set("Accept", "text/event-stream")
		resp, err := f.client.Do(req)
		if err != nil {
			opened <- false
			return
		}
		opened <- resp.StatusCode == http.StatusOK
		_, copyErr := io.Copy(io.Discard, resp.Body)
		closeErr := resp.Body.Close()
		if copyErr != nil || closeErr != nil {
			return
		}
	}()
	select {
	case ok := <-opened:
		if !ok {
			t.Fatal("listening stream did not open")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out opening the listening stream")
	}

	start := time.Now()
	f.harness.server.Stop()
	if elapsed := time.Since(start); elapsed > 7*time.Second {
		t.Fatalf("shutdown with a held Streamable HTTP stream took %s", elapsed)
	}
	if err := f.running.wait(t); err != nil {
		t.Fatalf("server returned error on shutdown: %v", err)
	}
}

func TestStreamableHTTPLoopbackHostHeaderProtection(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	initBody := []byte(initRequestJSON("2025-11-25"))
	reply, err := doStreamHTTP(ctx, f.client, streamHTTPRequest{
		method: http.MethodPost,
		target: f.baseURL + "/mcp/alpha-host/http",
		body:   initBody,
		headers: streamHTTPHeaders{
			token:  "token-alpha",
			accept: "application/json, text/event-stream",
		},
	})
	if err != nil {
		t.Fatalf("loopback host request: %v", err)
	}
	if reply.status != http.StatusOK {
		t.Fatalf("loopback Host header status = %d, want 200", reply.status)
	}

	foreignReq, err := http.NewRequestWithContext(ctx, http.MethodPost, f.baseURL+"/mcp/alpha-host/http", bytes.NewReader(initBody))
	if err != nil {
		t.Fatalf("create foreign host request: %v", err)
	}
	foreignReq.Host = "aegis.example.com"
	foreignReq.Header.Set("Content-Type", "application/json")
	foreignReq.Header.Set("Accept", "application/json, text/event-stream")
	foreignReq.Header.Set("Authorization", "Bearer token-alpha")
	resp, err := f.client.Do(foreignReq)
	if err != nil {
		t.Fatalf("foreign host request: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close foreign host response: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign Host header status = %d, want 403", resp.StatusCode)
	}
}

func TestStreamableHTTPClosedConnectionCancelsCommand(t *testing.T) {
	f := newStreamableFixture(t, harnessOptions{
		alphaOutput: "late response",
		alphaDelay:  time.Second,
		betaOutput:  "beta-up",
	}, nil)
	client := newStreamableClient(f)
	initCtx, cancelInit := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelInit()
	if err := client.initialize(initCtx); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	callCtx, cancelCall := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancelCall()
	start := time.Now()
	_, err := client.callTool(callCtx, "aegis_ssh_alpha-host", map[string]any{
		"command": "uptime",
		"reason":  "check that a dropped connection aborts the running command",
	})
	if err == nil {
		t.Fatal("cancelled tools/call unexpectedly succeeded")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancelled call did not return promptly: %s", elapsed)
	}

	waitCtx, cancelWait := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancelWait()
	waitForAuditText(waitCtx, t, f.harness.audit, `"decision":"CANCELLED"`)

	entries := decodeAudit(t, f.harness.audit)
	if len(entries) != 1 || entries[0]["decision"] != "CANCELLED" {
		t.Fatalf("expected a CANCELLED audit decision, got %v", entries)
	}
	if entries[0]["operation_class"] != "uptime" {
		t.Fatalf("unexpected operation class: %v", entries[0])
	}
}

func waitForAuditText(ctx context.Context, t *testing.T, buf interface{ String() string }, want string) {
	t.Helper()
	for {
		if strings.Contains(buf.String(), want) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for audit text %q; have %s", want, buf.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
}
