package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	mcpsdk "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	gossh "golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

// sshFixture is a minimal in-process SSH server.  It never leaves 127.0.0.1
// and exists only to exercise the gateway's caller and audit behaviour.
type sshFixture struct {
	listener  net.Listener
	hostKey   gossh.Signer
	authorize gossh.PublicKey
	output    string
	delay     time.Duration

	mu       sync.Mutex
	auths    int
	execs    int
	commands []string

	acceptEnv bool
	envs      []fixtureEnv
}

// fixtureEnv is one SSH environment variable a client offered to the fixture.
type fixtureEnv struct {
	Name  string
	Value string
}

func (f *sshFixture) executedCommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func (f *sshFixture) offeredEnv() []fixtureEnv {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fixtureEnv(nil), f.envs...)
}

// setAcceptEnv makes the fixture answer the SSH env request the way sshd does
// with AcceptEnv AEGIS_REQ when accept is true, and refuse every variable
// otherwise.
func (f *sshFixture) setAcceptEnv(accept bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.acceptEnv = accept
}

// answerEnv records one offered variable and replies true only for AEGIS_REQ
// when the fixture is configured to accept it.
func (f *sshFixture) answerEnv(req *gossh.Request) error {
	var env fixtureEnv
	if err := gossh.Unmarshal(req.Payload, &env); err != nil {
		env = fixtureEnv{}
	}
	f.mu.Lock()
	f.envs = append(f.envs, env)
	accept := f.acceptEnv && env.Name == "AEGIS_REQ"
	f.mu.Unlock()
	return req.Reply(accept, nil)
}

func newSSHFixture(t *testing.T, hostKey gossh.Signer, authorize gossh.PublicKey, output string, delay time.Duration) *sshFixture {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	f := &sshFixture{listener: listener, hostKey: hostKey, authorize: authorize, output: output, delay: delay}
	go f.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return f
}

func (f *sshFixture) counters() (auths, execs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.auths, f.execs
}

func (f *sshFixture) serve() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *sshFixture) handle(conn net.Conn) {
	defer conn.Close()

	serverCfg := &gossh.ServerConfig{
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			f.mu.Lock()
			f.auths++
			f.mu.Unlock()
			if !bytes.Equal(key.Marshal(), f.authorize.Marshal()) {
				return nil, fmt.Errorf("unknown client key")
			}
			return nil, nil
		},
	}
	serverCfg.AddHostKey(f.hostKey)

	serverConn, chans, reqs, err := gossh.NewServerConn(conn, serverCfg)
	if err != nil {
		return
	}
	defer serverConn.Close()
	go gossh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			_ = newChannel.Reject(gossh.UnknownChannelType, "unsupported channel")
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go func() {
			defer channel.Close()
			for req := range requests {
				if req.Type == "env" {
					if err := f.answerEnv(req); err != nil {
						return
					}
					continue
				}
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				f.mu.Lock()
				f.execs++
				var command struct{ Command string }
				if err := gossh.Unmarshal(req.Payload, &command); err != nil {
					command.Command = ""
				}
				f.commands = append(f.commands, command.Command)
				f.mu.Unlock()
				_ = req.Reply(true, nil)
				if f.delay > 0 {
					time.Sleep(f.delay)
				}
				_, _ = channel.Write([]byte(f.output))
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}

type fixtureKey struct {
	signer  gossh.Signer
	private ed25519.PrivateKey
	public  gossh.PublicKey
}

func newFixtureKey(t *testing.T) fixtureKey {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	sshPub, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	return fixtureKey{signer: signer, private: priv, public: sshPub}
}

func (k fixtureKey) writeFile(t *testing.T, dir, name string) string {
	t.Helper()

	block, err := gossh.MarshalPrivateKey(k.private, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

type harnessOptions struct {
	alphaOutput    string
	alphaLimit     int
	alphaDelay     time.Duration
	alphaAcceptEnv bool
	betaOutput     string
}

// syncBuffer is a mutex-protected byte buffer for audit output, safe to read
// while a background request is still writing its record.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(data)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

type isolationHarness struct {
	server *AegisServer
	audit  *syncBuffer
	alpha  *sshFixture
	beta   *sshFixture
}

func newIsolationHarness(t *testing.T, opts harnessOptions) *isolationHarness {
	t.Helper()

	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	keysDir := filepath.Join(root, "keys")
	for _, dir := range []string{configsDir, rulesDir, keysDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	profile := `{"profile_name":"test-readonly","executable_whitelist_regex":["^uptime$"],"whitelist_regex":["^uptime$"]}`
	if err := os.WriteFile(filepath.Join(rulesDir, "test-readonly.json"), []byte(profile), 0o600); err != nil {
		t.Fatalf("write rule profile: %v", err)
	}

	alphaHostKey := newFixtureKey(t)
	alphaClientKey := newFixtureKey(t)
	betaHostKey := newFixtureKey(t)
	betaClientKey := newFixtureKey(t)

	alpha := newSSHFixture(t, alphaHostKey.signer, alphaClientKey.public, opts.alphaOutput, opts.alphaDelay)
	alpha.setAcceptEnv(opts.alphaAcceptEnv)
	beta := newSSHFixture(t, betaHostKey.signer, betaClientKey.public, opts.betaOutput, 0)

	writeFixtureConfig(t, configsDir, keysDir, alpha, alphaHostKey, alphaClientKey, "alpha-host", "token-alpha", opts.alphaLimit)
	writeFixtureConfig(t, configsDir, keysDir, beta, betaHostKey, betaClientKey, "beta-host", "token-beta", 0)

	var logBuf syncBuffer
	server, err := NewAegisServer(configsDir, rulesDir, audit.NewWithWriter(&logBuf))
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	t.Cleanup(server.Stop)

	return &isolationHarness{server: server, audit: &logBuf, alpha: alpha, beta: beta}
}

func writeFixtureConfig(t *testing.T, dir, keysDir string, fixture *sshFixture, hostKey, clientKey fixtureKey, alias, token string, maxOutputBytes int) {
	t.Helper()

	host, portText, err := net.SplitHostPort(fixture.listener.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	cfg := config.HostConfig{
		ConfigType:         config.ConfigTypeHost,
		Alias:              alias,
		HostIP:             host,
		SSHPort:            port,
		SSHUser:            "operator",
		AuthMethod:         config.AuthMethodKey,
		KeyPath:            clientKey.writeFile(t, keysDir, alias+"_id_ed25519"),
		RuleProfile:        "test-readonly",
		TimeoutSeconds:     5,
		HostKeyFingerprint: gossh.FingerprintSHA256(hostKey.public),
		APIKeys:            []config.APIKey{{Key: token}},
		MaxOutputBytes:     maxOutputBytes,
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, alias+".json"), data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func callHostTool(t *testing.T, handler mcpserver.ToolHandlerFunc, ctx context.Context, args map[string]any) *mcpsdk.CallToolResult {
	t.Helper()

	req := mcpsdk.CallToolRequest{}
	req.Params.Arguments = args
	res, err := handler(ctx, req)
	if err != nil {
		t.Fatalf("tool handler returned transport error: %v", err)
	}
	return res
}

func resultText(t *testing.T, res *mcpsdk.CallToolResult) string {
	t.Helper()

	var sb strings.Builder
	for _, content := range res.Content {
		if text, ok := content.(mcpsdk.TextContent); ok {
			sb.WriteString(text.Text)
		}
	}
	if sb.Len() == 0 {
		t.Fatalf("tool result had no text content: %+v", res)
	}
	return sb.String()
}

func decodeAudit(t *testing.T, buf interface{ String() string }) []map[string]any {
	t.Helper()

	var entries []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode audit line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

func TestCallerKeysAndHostIdentitiesAreIsolated(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})

	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	ctxBeta := withAccessContext(context.Background(), "token-beta", "beta-host")

	alphaHandler := h.server.makeToolHandler("alpha-host")
	betaHandler := h.server.makeToolHandler("beta-host")

	resAlpha := callHostTool(t, alphaHandler, ctxAlpha, map[string]any{"command": "uptime", "reason": "check host availability"})
	if resAlpha.IsError || !strings.Contains(resultText(t, resAlpha), "alpha-up") {
		t.Fatalf("alpha caller should reach alpha host: %+v", resAlpha)
	}
	resBeta := callHostTool(t, betaHandler, ctxBeta, map[string]any{"command": "uptime", "reason": "check host availability"})
	if resBeta.IsError || !strings.Contains(resultText(t, resBeta), "beta-up") {
		t.Fatalf("beta caller should reach beta host: %+v", resBeta)
	}

	crossAlpha := callHostTool(t, alphaHandler, ctxBeta, map[string]any{"command": "uptime", "reason": "check host availability"})
	if !crossAlpha.IsError || !strings.Contains(resultText(t, crossAlpha), "not authorized") {
		t.Fatalf("beta caller reached alpha host: %+v", crossAlpha)
	}
	crossBeta := callHostTool(t, betaHandler, ctxAlpha, map[string]any{"command": "uptime", "reason": "check host availability"})
	if !crossBeta.IsError {
		t.Fatalf("alpha caller reached beta host: %+v", crossBeta)
	}

	alphaAuths, alphaExecs := h.alpha.counters()
	betaAuths, betaExecs := h.beta.counters()
	if alphaAuths != 1 || alphaExecs != 1 {
		t.Fatalf("alpha host saw unexpected traffic: auths=%d execs=%d", alphaAuths, alphaExecs)
	}
	if betaAuths != 1 || betaExecs != 1 {
		t.Fatalf("beta host saw unexpected traffic: auths=%d execs=%d", betaAuths, betaExecs)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 4 {
		t.Fatalf("expected four audit entries, got %d: %s", len(entries), h.audit.String())
	}
	required := []string{"correlation_id", "actor", "configured_host", "operation_class", "decision", "duration_ms"}
	for _, entry := range entries {
		for _, field := range required {
			if _, ok := entry[field]; !ok {
				t.Fatalf("audit entry missing %q: %v", field, entry)
			}
		}
	}
	if entries[0]["actor"] == entries[1]["actor"] {
		t.Fatalf("independent caller keys must produce distinct actors: %v", entries)
	}
	if entries[0]["correlation_id"] == entries[1]["correlation_id"] {
		t.Fatalf("correlation IDs must be unique per request: %v", entries)
	}
	if strings.Contains(h.audit.String(), "token-alpha") || strings.Contains(h.audit.String(), "token-beta") {
		t.Fatalf("audit output leaked a bearer token: %s", h.audit.String())
	}
}

func TestRevokedCallerKeyIsDeniedAtTheAuthLayer(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})

	req := httptest.NewRequest("GET", "https://aegis.local/mcp/alpha-host/sse", nil)
	req.Header.Set("Authorization", "Bearer token-alpha")
	access, err := h.server.authenticateSSERequest(req, "alpha-host")
	if err != nil {
		t.Fatalf("configured key was rejected: %v", err)
	}
	if access.Alias != "alpha-host" || access.Actor == "" {
		t.Fatalf("unexpected access context: %+v", access)
	}

	// A key for another host is denied before any command runs.
	reqBeta := httptest.NewRequest("GET", "https://aegis.local/mcp/beta-host/sse", nil)
	reqBeta.Header.Set("Authorization", "Bearer token-alpha")
	if _, err := h.server.authenticateSSERequest(reqBeta, "beta-host"); err == nil {
		t.Fatal("alpha key was accepted on the beta endpoint")
	}

	// Revoke token-alpha by removing it from the config and resyncing.
	configsDir := h.server.configsDir
	data, err := os.ReadFile(filepath.Join(configsDir, "alpha-host.json"))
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
	if err := os.WriteFile(filepath.Join(configsDir, "alpha-host.json"), updated, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := h.server.syncConfigs(); err != nil {
		t.Fatalf("resync configs: %v", err)
	}

	req = httptest.NewRequest("GET", "https://aegis.local/mcp/alpha-host/sse", nil)
	req.Header.Set("Authorization", "Bearer token-alpha")
	if _, err := h.server.authenticateSSERequest(req, "alpha-host"); err == nil {
		t.Fatal("revoked key was still accepted")
	}
	if _, ok := h.server.aliasForAPIKey("token-alpha"); ok {
		t.Fatal("revoked key still maps to a host")
	}
}

func TestFailedConfigReloadKeepsPreviousHostState(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	configPath := filepath.Join(h.server.configsDir, "alpha-host.json")

	original, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "unknown field",
			mutate: func(cfg map[string]any) {
				cfg["redaction_pattern"] = []string{`password=\S+`}
			},
		},
		{
			name: "invalid redaction pattern",
			mutate: func(cfg map[string]any) {
				cfg["redaction_enabled"] = true
				cfg["redaction_patterns"] = []string{`(password=\S+`}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var cfg map[string]any
			if err := json.Unmarshal(original, &cfg); err != nil {
				t.Fatalf("decode original config: %v", err)
			}
			tc.mutate(cfg)
			broken, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("marshal broken config: %v", err)
			}
			if err := os.WriteFile(configPath, broken, 0o600); err != nil {
				t.Fatalf("write broken config: %v", err)
			}

			if err := h.server.syncConfigs(); err == nil {
				t.Fatal("expected config resync to fail")
			}

			if alias, ok := h.server.aliasForAPIKey("token-alpha"); !ok || alias != "alpha-host" {
				t.Fatalf("previous host entry was not kept: alias=%q ok=%v", alias, ok)
			}
			res := callHostTool(
				t,
				h.server.makeToolHandler("alpha-host"),
				withAccessContext(context.Background(), "token-alpha", "alpha-host"),
				map[string]any{"command": "uptime", "reason": "check that the previous host configuration still serves"},
			)
			if res.IsError || !strings.Contains(resultText(t, res), "alpha-up") {
				t.Fatalf("previous host configuration did not keep serving: %+v", res)
			}

			if err := os.WriteFile(configPath, original, 0o600); err != nil {
				t.Fatalf("restore config: %v", err)
			}
			if err := h.server.syncConfigs(); err != nil {
				t.Fatalf("restore resync: %v", err)
			}
		})
	}
}

func TestAuditOmitsArgumentsSecretsAndResponseContent(t *testing.T) {
	const (
		argumentSecret = "SYNTHETIC-ARGUMENT-SECRET-42f9"
		responseSecret = "SYNTHETIC-RESPONSE-SECRET-73a1"
	)
	h := newIsolationHarness(t, harnessOptions{alphaOutput: responseSecret + " alpha-up", betaOutput: "beta-up"})

	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	handler := h.server.makeToolHandler("alpha-host")

	blocked := callHostTool(t, handler, ctxAlpha, map[string]any{"command": "uptime " + argumentSecret, "reason": "check host availability"})
	if !blocked.IsError {
		t.Fatalf("command with unexpected argument should be blocked: %+v", blocked)
	}

	allowed := callHostTool(t, handler, ctxAlpha, map[string]any{"command": "uptime", "reason": "check host availability"})
	if allowed.IsError || !strings.Contains(resultText(t, allowed), responseSecret) {
		t.Fatalf("expected command output to reach the caller: %+v", allowed)
	}

	logged := h.audit.String()
	for _, forbidden := range []string{argumentSecret, responseSecret, "uptime " + argumentSecret} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("audit output leaked %q: %s", forbidden, logged)
		}
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 2 {
		t.Fatalf("expected two audit entries, got %d: %s", len(entries), logged)
	}
	if entries[0]["decision"] != "FAIL" || entries[0]["operation_class"] != "uptime" {
		t.Fatalf("unexpected blocked entry: %v", entries[0])
	}
	if entries[1]["decision"] != "PASS" || entries[1]["operation_class"] != "uptime" {
		t.Fatalf("unexpected allowed entry: %v", entries[1])
	}
}

func TestOutputLimitTruncatesToolResponse(t *testing.T) {
	const marker = "END-OF-RESPONSE-MARKER"
	h := newIsolationHarness(t, harnessOptions{
		alphaOutput: strings.Repeat("B", 4096) + marker,
		alphaLimit:  512,
		betaOutput:  "beta-up",
	})

	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctxAlpha, map[string]any{"command": "uptime", "reason": "check host availability"})
	text := resultText(t, res)
	if strings.Contains(text, marker) {
		t.Fatalf("response exceeded the output limit: %q", text)
	}
	if !strings.Contains(text, "truncated at the configured output limit") {
		t.Fatalf("response did not flag truncation: %q", text)
	}
	if len(text) > 600 {
		t.Fatalf("response was not bounded by the 512-byte cap: %d bytes", len(text))
	}
	if strings.Contains(h.audit.String(), marker) || strings.Contains(h.audit.String(), strings.Repeat("B", 64)) {
		t.Fatalf("audit output stored response content: %s", h.audit.String())
	}
}

func TestCancellationIsAuditedAndStopsTheCommand(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{
		alphaOutput: "late response",
		alphaDelay:  time.Second,
		betaOutput:  "beta-up",
	})

	ctxAlpha := withAccessContext(context.Background(), "token-alpha", "alpha-host")
	ctx, cancel := context.WithTimeout(ctxAlpha, 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	res := callHostTool(t, h.server.makeToolHandler("alpha-host"), ctx, map[string]any{"command": "uptime", "reason": "check host availability"})
	if !res.IsError {
		t.Fatalf("cancelled call should return an error: %+v", res)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancellation did not return promptly: %s", elapsed)
	}

	_, execs := h.alpha.counters()
	if execs != 1 {
		t.Fatalf("expected one aborted command, got execs=%d", execs)
	}

	entries := decodeAudit(t, h.audit)
	if len(entries) != 1 || entries[0]["decision"] != "CANCELLED" {
		t.Fatalf("expected a CANCELLED audit decision, got %v", entries)
	}
}
