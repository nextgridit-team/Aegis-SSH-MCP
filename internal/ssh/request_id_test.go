package ssh

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/config"
)

// syntheticRequestID is a made-up 128-bit request ID for the fixtures.
const syntheticRequestID = "6f1d2c3b4a5968778695a4b3c2d1e0f9"

// offeredEnv is one SSH environment variable a client offered to the session.
type offeredEnv struct {
	Name  string
	Value string
}

// requestIDFixture is a synthetic SSH server that answers the SSH protocol's
// env request the way sshd does with AcceptEnv: it accepts AEGIS_REQ only
// when configured to, refuses every other variable, and records what the
// client offered and which command text it asked to run.
type requestIDFixture struct {
	listener  net.Listener
	hostKey   testKey
	clientKey testKey
	output    string
	acceptEnv bool
	stallEnv  bool
	delay     time.Duration

	mu       sync.Mutex
	envs     []offeredEnv
	commands []string
	execs    int
}

type requestIDFixtureOptions struct {
	output    string
	acceptEnv bool
	stallEnv  bool
	delay     time.Duration
}

func startRequestIDFixture(t *testing.T, opts requestIDFixtureOptions) *requestIDFixture {
	t.Helper()

	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	fixture := &requestIDFixture{
		listener:  listener,
		hostKey:   newTestKey(t),
		clientKey: newTestKey(t),
		output:    opts.output,
		acceptEnv: opts.acceptEnv,
		stallEnv:  opts.stallEnv,
		delay:     opts.delay,
	}
	go fixture.serve()
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close fixture listener: %v", err)
		}
	})
	return fixture
}

func (f *requestIDFixture) hostConfig(t *testing.T, sendRequestID bool) *config.HostConfig {
	t.Helper()

	cfg := fixedHostConfig(t, f.listener.Addr().String(), writeKeyFile(t, f.clientKey),
		gossh.FingerprintSHA256(f.hostKey.public))
	cfg.SendRequestID = sendRequestID
	return cfg
}

func (f *requestIDFixture) offeredEnv() []offeredEnv {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]offeredEnv(nil), f.envs...)
}

func (f *requestIDFixture) executedCommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func (f *requestIDFixture) execCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.execs
}

func (f *requestIDFixture) serve() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handle(conn)
	}
}

func (f *requestIDFixture) handle(conn net.Conn) {
	defer conn.Close()

	serverCfg := &gossh.ServerConfig{
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if !bytes.Equal(key.Marshal(), f.clientKey.public.Marshal()) {
				return nil, errors.New("unknown client key")
			}
			return nil, nil
		},
	}
	serverCfg.AddHostKey(f.hostKey.signer)

	serverConn, chans, reqs, err := gossh.NewServerConn(conn, serverCfg)
	if err != nil {
		return
	}
	defer serverConn.Close()
	go gossh.DiscardRequests(reqs)

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			if err := newChannel.Reject(gossh.UnknownChannelType, "unsupported channel"); err != nil {
				return
			}
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go f.serveSession(channel, requests)
	}
}

func (f *requestIDFixture) serveSession(channel gossh.Channel, requests <-chan *gossh.Request) {
	defer channel.Close()

	for req := range requests {
		switch req.Type {
		case "env":
			f.answerEnv(req)
		case "exec":
			f.runCommand(channel, req)
			return
		default:
			if err := req.Reply(false, nil); err != nil {
				return
			}
		}
	}
}

// answerEnv records every variable offered and replies the way sshd does with
// AcceptEnv: AEGIS_REQ is accepted only when the fixture is configured to
// accept it.  A stalled fixture reads the request without answering it.
func (f *requestIDFixture) answerEnv(req *gossh.Request) {
	var offered offeredEnv
	if err := gossh.Unmarshal(req.Payload, &offered); err != nil {
		offered = offeredEnv{}
	}

	f.mu.Lock()
	f.envs = append(f.envs, offered)
	accept := f.acceptEnv && offered.Name == RequestIDEnvName
	stall := f.stallEnv
	f.mu.Unlock()

	if stall {
		return
	}
	if err := req.Reply(accept, nil); err != nil {
		return
	}
}

func (f *requestIDFixture) runCommand(channel gossh.Channel, req *gossh.Request) {
	var command struct{ Command string }
	if err := gossh.Unmarshal(req.Payload, &command); err != nil {
		command.Command = ""
	}

	f.mu.Lock()
	f.execs++
	f.commands = append(f.commands, command.Command)
	f.mu.Unlock()

	if err := req.Reply(true, nil); err != nil {
		return
	}
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	if _, err := channel.Write([]byte(f.output)); err != nil {
		return
	}
	if _, err := channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0})); err != nil {
		return
	}
}

func TestExecuteSendsRequestIDWhenServerAccepts(t *testing.T) {
	t.Parallel()

	fixture := startRequestIDFixture(t, requestIDFixtureOptions{output: "up 9 days", acceptEnv: true})
	cfg := fixture.hostConfig(t, true)
	ctx := WithRequestID(context.Background(), syntheticRequestID)

	result, err := ExecuteContext(ctx, cfg, "uptime")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.Stdout != "up 9 days" || result.ExitCode != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.RequestIDDelivery != RequestIDAccepted {
		t.Fatalf("request ID delivery = %q, want %q", result.RequestIDDelivery, RequestIDAccepted)
	}

	envs := fixture.offeredEnv()
	if len(envs) != 1 {
		t.Fatalf("expected one env request, got %v", envs)
	}
	if envs[0].Name != RequestIDEnvName || envs[0].Value != syntheticRequestID {
		t.Fatalf("offered env = %+v, want %s=%s", envs[0], RequestIDEnvName, syntheticRequestID)
	}

	if commands := fixture.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
		t.Fatalf("command text changed: %q", commands)
	}
}

func TestExecuteRunsCommandWhenServerRefusesRequestID(t *testing.T) {
	t.Parallel()

	fixture := startRequestIDFixture(t, requestIDFixtureOptions{output: "up 2 days"})
	cfg := fixture.hostConfig(t, true)
	ctx := WithRequestID(context.Background(), syntheticRequestID)

	result, err := ExecuteContext(ctx, cfg, "uptime")
	if err != nil {
		t.Fatalf("a refused request ID must not stop the command: %v", err)
	}
	if result.Stdout != "up 2 days" || result.ExitCode != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.RequestIDDelivery != RequestIDRefused {
		t.Fatalf("request ID delivery = %q, want %q", result.RequestIDDelivery, RequestIDRefused)
	}

	envs := fixture.offeredEnv()
	if len(envs) != 1 || envs[0].Value != syntheticRequestID {
		t.Fatalf("expected the request ID to be offered once, got %v", envs)
	}
	if commands := fixture.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
		t.Fatalf("command text changed: %q", commands)
	}
}

func TestExecuteDoesNotOfferRequestIDWhenSettingIsOff(t *testing.T) {
	t.Parallel()

	fixture := startRequestIDFixture(t, requestIDFixtureOptions{output: "up 1 day", acceptEnv: true})
	cfg := fixture.hostConfig(t, false)
	ctx := WithRequestID(context.Background(), syntheticRequestID)

	result, err := ExecuteContext(ctx, cfg, "uptime")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.RequestIDDelivery != RequestIDNotSent {
		t.Fatalf("request ID delivery = %q, want %q", result.RequestIDDelivery, RequestIDNotSent)
	}
	if envs := fixture.offeredEnv(); len(envs) != 0 {
		t.Fatalf("request ID was offered while the setting is off: %v", envs)
	}
	if commands := fixture.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
		t.Fatalf("command text changed: %q", commands)
	}
}

func TestExecuteNeverOffersMalformedRequestID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		requestID string
	}{
		{name: "empty", requestID: ""},
		{name: "not a token", requestID: "bad value\nX-AEGIS: 1"},
		{name: "too long", requestID: strings.Repeat("a", 65)},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			fixture := startRequestIDFixture(t, requestIDFixtureOptions{output: "up 3 days", acceptEnv: true})
			cfg := fixture.hostConfig(t, true)
			ctx := WithRequestID(context.Background(), tc.requestID)

			result, err := ExecuteContext(ctx, cfg, "uptime")
			if err != nil {
				t.Fatalf("a request ID that is not a plain token must not stop the command: %v", err)
			}
			if result.RequestIDDelivery != RequestIDRefused {
				t.Fatalf("request ID delivery = %q, want %q", result.RequestIDDelivery, RequestIDRefused)
			}
			if envs := fixture.offeredEnv(); len(envs) != 0 {
				t.Fatalf("malformed request ID was offered to the server: %v", envs)
			}
			if commands := fixture.executedCommands(); len(commands) != 1 || commands[0] != "uptime" {
				t.Fatalf("command text changed: %q", commands)
			}
		})
	}
}

func TestExecuteContextCancelsWhenServerNeverAnswersRequestID(t *testing.T) {
	t.Parallel()

	fixture := startRequestIDFixture(t, requestIDFixtureOptions{output: "late output", acceptEnv: true, stallEnv: true})
	cfg := fixture.hostConfig(t, true)
	cfg.TimeoutSeconds = 5

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	ctx = WithRequestID(ctx, syntheticRequestID)

	start := time.Now()
	_, err := ExecuteContext(ctx, cfg, "uptime")
	if err == nil || !strings.Contains(err.Error(), "command cancelled") {
		t.Fatalf("expected a cancellation error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancellation did not interrupt the env request promptly: %s", elapsed)
	}

	envs := fixture.offeredEnv()
	if len(envs) != 1 || envs[0].Value != syntheticRequestID {
		t.Fatalf("expected one offered request ID, got %v", envs)
	}
	if fixture.execCount() != 0 {
		t.Fatalf("command started after cancellation: execs=%d", fixture.execCount())
	}
}

func TestExecuteContextCancelsRunningCommandWithRequestIDEnabled(t *testing.T) {
	t.Parallel()

	fixture := startRequestIDFixture(t, requestIDFixtureOptions{
		output:    "late output",
		acceptEnv: true,
		delay:     3 * time.Second,
	})
	cfg := fixture.hostConfig(t, true)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	ctx = WithRequestID(ctx, syntheticRequestID)

	start := time.Now()
	_, err := ExecuteContext(ctx, cfg, "uptime")
	if err == nil || !strings.Contains(err.Error(), "command cancelled") {
		t.Fatalf("expected a cancellation error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancellation did not interrupt the command promptly: %s", elapsed)
	}

	envs := fixture.offeredEnv()
	if len(envs) != 1 || envs[0].Name != RequestIDEnvName || envs[0].Value != syntheticRequestID {
		t.Fatalf("expected one offered request ID, got %v", envs)
	}
	if fixture.execCount() != 1 {
		t.Fatalf("expected exactly one aborted exec, got %d", fixture.execCount())
	}
}
