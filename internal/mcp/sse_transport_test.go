package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
)

type tlsFixture struct {
	certFile string
	keyFile  string
	pool     *x509.CertPool
}

func newTLSFixture(t *testing.T, dir string) tlsFixture {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TLS key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Aegis SSE Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal TLS key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatalf("write certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(certificate)

	return tlsFixture{certFile: certFile, keyFile: keyFile, pool: pool}
}

func newTLSHTTPClient(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()

	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for free port: %v", err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close free port listener: %v", err)
	}
	return addr
}

type runningSSE struct {
	errCh chan error
}

func (r *runningSSE) wait(t *testing.T) error {
	t.Helper()

	select {
	case err := <-r.errCh:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("SSE server did not return")
		return nil
	}
}

func startSSEServer(t *testing.T, srv *AegisServer, cfg SSEConfig, client *http.Client, probeURL string) *runningSSE {
	t.Helper()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.StartSSE(cfg)
	}()
	running := &runningSSE{errCh: errCh}

	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-errCh:
			t.Fatalf("SSE server exited during start-up: %v", err)
		default:
		}

		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if err == nil {
			var resp *http.Response
			resp, err = client.Do(req)
			if err == nil {
				_ = resp.Body.Close()
				cancel()
				return running
			}
		}
		cancel()
		if time.Now().After(deadline) {
			t.Fatalf("SSE server did not listen at %s: %v", probeURL, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type sseServerFixture struct {
	harness *isolationHarness
	addr    string
	baseURL string
	client  *http.Client
	running *runningSSE
}

func newTLSSSEFixture(t *testing.T, opts harnessOptions) *sseServerFixture {
	t.Helper()

	h := newIsolationHarness(t, opts)
	tlsFiles := newTLSFixture(t, t.TempDir())
	addr := freeLoopbackAddr(t)
	client := newTLSHTTPClient(tlsFiles.pool)
	cfg := SSEConfig{
		Addr:        addr,
		BaseURL:     "https://" + addr,
		BasePath:    "/mcp",
		TLSCertFile: tlsFiles.certFile,
		TLSKeyFile:  tlsFiles.keyFile,
	}
	running := startSSEServer(t, h.server, cfg, client, cfg.BaseURL+"/mcp/alpha-host/sse")
	return &sseServerFixture{
		harness: h,
		addr:    addr,
		baseURL: cfg.BaseURL,
		client:  client,
		running: running,
	}
}

func newHTTPSSEFixture(t *testing.T, opts harnessOptions) *sseServerFixture {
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
	running := startSSEServer(t, h.server, cfg, client, cfg.BaseURL+"/mcp/alpha-host/sse")
	return &sseServerFixture{
		harness: h,
		addr:    addr,
		baseURL: cfg.BaseURL,
		client:  client,
		running: running,
	}
}

type rpcReply struct {
	result json.RawMessage
	errMsg string
}

type sseTestClient struct {
	httpClient   *http.Client
	token        string
	endpoint     string
	streamCancel context.CancelFunc
	streamDone   chan struct{}
	streamErr    error
	endpointCh   chan string
	mu           sync.Mutex
	waiters      map[int64]chan rpcReply
	nextID       int64
}

func connectSSEClient(t *testing.T, httpClient *http.Client, sseURL, token string) *sseTestClient {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sseURL, nil)
	if err != nil {
		cancel()
		t.Fatalf("create SSE request: %v", err)
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("connect SSE: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		cancel()
		if readErr != nil {
			t.Fatalf("read SSE error response: %v", readErr)
		}
		t.Fatalf("connect SSE status %d: %s", resp.StatusCode, body)
	}

	client := &sseTestClient{
		httpClient:   httpClient,
		token:        token,
		streamCancel: cancel,
		streamDone:   make(chan struct{}),
		endpointCh:   make(chan string, 1),
		waiters:      make(map[int64]chan rpcReply),
	}
	go client.readStream(resp.Body)

	select {
	case endpoint := <-client.endpointCh:
		client.endpoint = endpoint
	case <-client.streamDone:
		cancel()
		t.Fatalf("SSE stream ended before endpoint event: %v", client.streamErr)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out waiting for SSE endpoint event")
	}

	t.Cleanup(client.Close)
	return client
}

func (c *sseTestClient) Close() {
	c.streamCancel()
	select {
	case <-c.streamDone:
	case <-time.After(2 * time.Second):
	}
}

func (c *sseTestClient) readStream(body io.ReadCloser) {
	defer close(c.streamDone)
	defer func() {
		_ = body.Close()
	}()

	reader := bufio.NewReader(body)
	var eventName, data string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			c.streamErr = err
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if eventName != "" && data != "" {
				c.dispatch(eventName, data)
				eventName, data = "", ""
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, "event:"):
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			data = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
}

func (c *sseTestClient) dispatch(eventName, data string) {
	switch eventName {
	case "endpoint":
		select {
		case c.endpointCh <- data:
		default:
		}
	case "message":
		var message struct {
			ID     *int64          `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &message); err != nil || message.ID == nil {
			return
		}
		c.mu.Lock()
		waiter, ok := c.waiters[*message.ID]
		delete(c.waiters, *message.ID)
		c.mu.Unlock()
		if !ok {
			return
		}
		reply := rpcReply{result: message.Result}
		if message.Error != nil {
			reply.errMsg = message.Error.Message
		}
		waiter <- reply
	}
}

func (c *sseTestClient) dropWaiter(id int64) {
	c.mu.Lock()
	delete(c.waiters, id)
	c.mu.Unlock()
}

func (c *sseTestClient) post(ctx context.Context, body []byte) (int, string, error) {
	return c.postWithToken(ctx, c.token, body)
}

func (c *sseTestClient) postWithToken(ctx context.Context, token string, body []byte) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(respBody), nil
}

func (c *sseTestClient) rpc(ctx context.Context, method string, params any) (json.RawMessage, error) {
	return c.rpcWithToken(ctx, c.token, method, params)
}

func (c *sseTestClient) rpcWithToken(ctx context.Context, token, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	waiter := make(chan rpcReply, 1)
	c.waiters[id] = waiter
	c.mu.Unlock()

	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		c.dropWaiter(id)
		return nil, err
	}
	status, respBody, err := c.postWithToken(ctx, token, body)
	if err != nil {
		c.dropWaiter(id)
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		c.dropWaiter(id)
		return nil, fmt.Errorf("%s returned HTTP %d: %s", method, status, respBody)
	}

	select {
	case reply := <-waiter:
		if reply.errMsg != "" {
			return nil, fmt.Errorf("%s failed: %s", method, reply.errMsg)
		}
		return reply.result, nil
	case <-ctx.Done():
		c.dropWaiter(id)
		return nil, ctx.Err()
	case <-c.streamDone:
		c.dropWaiter(id)
		return nil, fmt.Errorf("SSE stream closed: %w", c.streamErr)
	}
}

func (c *sseTestClient) notify(ctx context.Context, method string) error {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  method,
	})
	if err != nil {
		return err
	}
	status, respBody, err := c.post(ctx, body)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		return fmt.Errorf("%s returned HTTP %d: %s", method, status, respBody)
	}
	return nil
}

func (c *sseTestClient) initialize(t *testing.T) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := c.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "external-sse-test", "version": "1.0"},
	})
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	var result struct {
		ServerInfo struct {
			Name string `json:"name"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode initialize result: %v", err)
	}
	if result.ServerInfo.Name != "Aegis-SSH-MCP" {
		t.Fatalf("unexpected server name %q", result.ServerInfo.Name)
	}
	if err := c.notify(ctx, "notifications/initialized"); err != nil {
		t.Fatalf("notifications/initialized: %v", err)
	}
}

func (c *sseTestClient) listTools(t *testing.T) []string {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	raw, err := c.rpc(ctx, "tools/list", map[string]any{})
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	var result struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode tools/list result: %v", err)
	}
	names := make([]string, 0, len(result.Tools))
	for _, tool := range result.Tools {
		names = append(names, tool.Name)
	}
	return names
}

func (c *sseTestClient) callTool(ctx context.Context, name string, args map[string]any) (*mcpsdk.CallToolResult, error) {
	raw, err := c.rpc(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	})
	if err != nil {
		return nil, err
	}
	return mcpsdk.ParseCallToolResult(&raw)
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestSSETransportEndToEnd(t *testing.T) {
	f := newTLSSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})

	client := connectSSEClient(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	endpoint, err := url.Parse(client.endpoint)
	if err != nil {
		t.Fatalf("parse endpoint event URL %q: %v", client.endpoint, err)
	}
	if endpoint.Path != "/mcp/alpha-host/message" {
		t.Fatalf("unexpected message endpoint path %q", endpoint.Path)
	}
	if strings.TrimSpace(endpoint.Query().Get("sessionId")) == "" {
		t.Fatal("endpoint event did not include a sessionId")
	}

	client.initialize(t)

	names := client.listTools(t)
	if !containsString(names, "aegis_ssh_alpha-host") || !containsString(names, "aegis_check_alpha-host") || !containsString(names, "aegis_request_alpha-host") || !containsString(names, "aegis_status") {
		t.Fatalf("tools/list missing expected tools: %v", names)
	}
	if containsString(names, "aegis_ssh_beta-host") || containsString(names, "aegis_check_beta-host") || containsString(names, "aegis_request_beta-host") || len(names) != 4 {
		t.Fatalf("tools/list leaked another host's tools: %v", names)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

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

	sessionOnly, err := client.rpcWithToken(ctx, "", "tools/list", map[string]any{})
	if err != nil {
		t.Fatalf("established session without bearer header: %v", err)
	}
	if !strings.Contains(string(sessionOnly), "aegis_ssh_alpha-host") {
		t.Fatalf("established session without bearer header returned: %s", sessionOnly)
	}
}

func TestSSERejectsMissingAndWrongBearerTokens(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	url := f.baseURL + "/mcp/alpha-host/sse"

	missing := rawGet(t, f.client, url, "")
	if missing.status != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", missing.status)
	}
	if !strings.Contains(missing.body, "missing bearer token") {
		t.Fatalf("missing token body = %q", missing.body)
	}
	if challenge := missing.header.Get("WWW-Authenticate"); !strings.Contains(challenge, `error="invalid_request"`) {
		t.Fatalf("missing token challenge = %q", challenge)
	}

	wrong := rawGet(t, f.client, url, "not-a-configured-token")
	if wrong.status != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", wrong.status)
	}
	if !strings.Contains(wrong.body, "invalid bearer token") {
		t.Fatalf("wrong token body = %q", wrong.body)
	}
	if challenge := wrong.header.Get("WWW-Authenticate"); !strings.Contains(challenge, `error="invalid_token"`) {
		t.Fatalf("wrong token challenge = %q", challenge)
	}

	messageURL := f.baseURL + "/mcp/alpha-host/message"
	listBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	messageMissing := rawPost(t, f.client, messageURL, "", listBody)
	if messageMissing.status != http.StatusUnauthorized {
		t.Fatalf("missing token on message endpoint status = %d, want 401", messageMissing.status)
	}
	messageWrong := rawPost(t, f.client, messageURL, "not-a-configured-token", listBody)
	if messageWrong.status != http.StatusUnauthorized {
		t.Fatalf("wrong token on message endpoint status = %d, want 401", messageWrong.status)
	}
}

func TestSSERejectsOtherHostBearerToken(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})

	alphaWithBeta := rawGet(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-beta")
	if alphaWithBeta.status != http.StatusUnauthorized {
		t.Fatalf("beta token on alpha endpoint status = %d, want 401", alphaWithBeta.status)
	}
	if !strings.Contains(alphaWithBeta.body, "bearer token is not authorized for this endpoint") {
		t.Fatalf("beta token on alpha endpoint body = %q", alphaWithBeta.body)
	}

	betaWithAlpha := rawGet(t, f.client, f.baseURL+"/mcp/beta-host/sse", "token-alpha")
	if betaWithAlpha.status != http.StatusUnauthorized {
		t.Fatalf("alpha token on beta endpoint status = %d, want 401", betaWithAlpha.status)
	}
	if !strings.Contains(betaWithAlpha.body, "bearer token is not authorized for this endpoint") {
		t.Fatalf("alpha token on beta endpoint body = %q", betaWithAlpha.body)
	}

	listBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	messageWithBeta := rawPost(t, f.client, f.baseURL+"/mcp/alpha-host/message", "token-beta", listBody)
	if messageWithBeta.status != http.StatusUnauthorized {
		t.Fatalf("beta token on alpha message endpoint status = %d, want 401", messageWithBeta.status)
	}
	if !strings.Contains(messageWithBeta.body, "bearer token is not authorized for this endpoint") {
		t.Fatalf("beta token on alpha message endpoint body = %q", messageWithBeta.body)
	}

	beta := connectSSEClient(t, f.client, f.baseURL+"/mcp/beta-host/sse", "token-beta")
	if !strings.Contains(beta.endpoint, "/mcp/beta-host/message") {
		t.Fatalf("beta endpoint event = %q", beta.endpoint)
	}
}

func TestSSERejectsAnotherCallersSession(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	alpha := connectSSEClient(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	alpha.initialize(t)

	endpoint, err := url.Parse(alpha.endpoint)
	if err != nil {
		t.Fatalf("parse endpoint URL %q: %v", alpha.endpoint, err)
	}
	sessionID := endpoint.Query().Get("sessionId")
	if sessionID == "" {
		t.Fatal("alpha session has no sessionId")
	}
	listBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)

	betaTokenOnAlphaSession := rawPost(t, f.client, alpha.endpoint, "token-beta", listBody)
	if betaTokenOnAlphaSession.status != http.StatusUnauthorized {
		t.Fatalf("beta token with alpha session status = %d, want 401", betaTokenOnAlphaSession.status)
	}
	if !strings.Contains(betaTokenOnAlphaSession.body, "invalid bearer token for session") {
		t.Fatalf("beta token with alpha session body = %q", betaTokenOnAlphaSession.body)
	}

	wrongTokenOnAlphaSession := rawPost(t, f.client, alpha.endpoint, "wrong-token", listBody)
	if wrongTokenOnAlphaSession.status != http.StatusUnauthorized {
		t.Fatalf("wrong token with alpha session status = %d, want 401", wrongTokenOnAlphaSession.status)
	}
	if !strings.Contains(wrongTokenOnAlphaSession.body, "invalid bearer token for session") {
		t.Fatalf("wrong token with alpha session body = %q", wrongTokenOnAlphaSession.body)
	}

	betaEndpoint := f.baseURL + "/mcp/beta-host/message?sessionId=" + url.QueryEscape(sessionID)
	alphaSessionOnBetaEndpoint := rawPost(t, f.client, betaEndpoint, "token-beta", listBody)
	if alphaSessionOnBetaEndpoint.status != http.StatusUnauthorized {
		t.Fatalf("alpha session on beta endpoint status = %d, want 401", alphaSessionOnBetaEndpoint.status)
	}
	if !strings.Contains(alphaSessionOnBetaEndpoint.body, "session is not authorized for this endpoint") {
		t.Fatalf("alpha session on beta endpoint body = %q", alphaSessionOnBetaEndpoint.body)
	}

	unknownSession := f.baseURL + "/mcp/alpha-host/message?sessionId=unknown-session"
	unknown := rawPost(t, f.client, unknownSession, "token-alpha", listBody)
	if unknown.status != http.StatusUnauthorized {
		t.Fatalf("unknown session status = %d, want 401", unknown.status)
	}
	if !strings.Contains(unknown.body, "invalid session") {
		t.Fatalf("unknown session body = %q", unknown.body)
	}

	alphaAuths, alphaExecs := f.harness.alpha.counters()
	betaAuths, betaExecs := f.harness.beta.counters()
	if alphaAuths != 0 || alphaExecs != 0 || betaAuths != 0 || betaExecs != 0 {
		t.Fatalf("rejected session requests reached a host: alpha=%d/%d beta=%d/%d", alphaAuths, alphaExecs, betaAuths, betaExecs)
	}
}

func TestSSERevokedTokenIsRejectedOnOpenSession(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	alpha := connectSSEClient(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	alpha.initialize(t)
	if names := alpha.listTools(t); !containsString(names, "aegis_ssh_alpha-host") {
		t.Fatalf("open session did not list alpha tool before revocation: %v", names)
	}

	removeHostAPIKeys(t, filepath.Join(f.harness.server.configsDir, "alpha-host.json"), f.harness.server)
	listBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)

	withToken := rawPost(t, f.client, alpha.endpoint, "token-alpha", listBody)
	if withToken.status != http.StatusUnauthorized {
		t.Fatalf("revoked token with open session status = %d, want 401", withToken.status)
	}
	if !strings.Contains(withToken.body, "bearer token is no longer authorized") {
		t.Fatalf("revoked token with open session body = %q", withToken.body)
	}

	withoutToken := rawPost(t, f.client, alpha.endpoint, "", listBody)
	if withoutToken.status != http.StatusUnauthorized {
		t.Fatalf("session-only request after revocation status = %d, want 401", withoutToken.status)
	}
	if !strings.Contains(withoutToken.body, "bearer token is no longer authorized") {
		t.Fatalf("session-only request after revocation body = %q", withoutToken.body)
	}

	newConnection := rawGet(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	if newConnection.status != http.StatusUnauthorized {
		t.Fatalf("revoked token new connection status = %d, want 401", newConnection.status)
	}
}

func TestSSEShutdownWithOpenSession(t *testing.T) {
	f := newHTTPSSEFixture(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	alpha := connectSSEClient(t, f.client, f.baseURL+"/mcp/alpha-host/sse", "token-alpha")
	alpha.initialize(t)

	start := time.Now()
	f.harness.server.Stop()
	elapsed := time.Since(start)
	if elapsed > 7*time.Second {
		t.Fatalf("shutdown with an open session took %s", elapsed)
	}

	if err := f.running.wait(t); err != nil {
		t.Fatalf("SSE server returned error on shutdown: %v", err)
	}

	dialer := &net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := dialer.DialContext(context.Background(), "tcp", f.addr)
	if err == nil {
		_ = conn.Close()
		t.Fatal("listener still accepts connections after shutdown")
	}
}

func removeHostAPIKeys(t *testing.T, configPath string, server *AegisServer) {
	t.Helper()

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	delete(cfg, "api_keys")
	updated, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(configPath, updated, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}
}

type rawRequest struct {
	method string
	target string
	token  string
	body   []byte
}

type httpReply struct {
	status int
	body   string
	header http.Header
}

func rawGet(t *testing.T, client *http.Client, target, token string) httpReply {
	t.Helper()
	return rawHTTPRequest(t, client, rawRequest{method: http.MethodGet, target: target, token: token})
}

func rawPost(t *testing.T, client *http.Client, target, token string, body []byte) httpReply {
	t.Helper()
	return rawHTTPRequest(t, client, rawRequest{method: http.MethodPost, target: target, token: token, body: body})
}

func rawHTTPRequest(t *testing.T, client *http.Client, spec rawRequest) httpReply {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var reader io.Reader
	if spec.body != nil {
		reader = bytes.NewReader(spec.body)
	}
	req, err := http.NewRequestWithContext(ctx, spec.method, spec.target, reader)
	if err != nil {
		t.Fatalf("create %s request: %v", spec.method, err)
	}
	if spec.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if spec.token != "" {
		req.Header.Set("Authorization", "Bearer "+spec.token)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", spec.method, spec.target, err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return httpReply{status: resp.StatusCode, body: string(data), header: resp.Header.Clone()}
}
