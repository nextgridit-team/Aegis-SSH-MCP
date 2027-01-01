package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/config"
)

// testKey is a disposable identity used by the in-process fixtures.
type testKey struct {
	signer  gossh.Signer
	private ed25519.PrivateKey
	public  gossh.PublicKey
}

func newTestKey(t *testing.T) testKey {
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

	return testKey{signer: signer, private: priv, public: sshPub}
}

// writeKeyFile writes the client key as an OpenSSH private key with 0600
// permissions, the only mode the executor accepts.
func writeKeyFile(t *testing.T, key testKey) string {
	t.Helper()

	block, err := gossh.MarshalPrivateKey(key.private, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return path
}

// fixtureServer is a synthetic SSH server.  It records how far a client got so
// tests can assert that a rejected identity never reaches authentication or
// command execution.
type fixtureServer struct {
	listener  net.Listener
	hostKey   gossh.Signer
	authorize gossh.PublicKey
	output    string
	delay     time.Duration

	mu           sync.Mutex
	accepts      int
	authAttempts int
	execCount    int
}

func startFixtureServer(t *testing.T, hostKey gossh.Signer, authorize gossh.PublicKey, output string) *fixtureServer {
	t.Helper()
	return startFixtureServerWithDelay(t, hostKey, authorize, output, 0)
}

func startFixtureServerWithDelay(t *testing.T, hostKey gossh.Signer, authorize gossh.PublicKey, output string, delay time.Duration) *fixtureServer {
	t.Helper()
	return startFixtureServerWithOptions(t, hostKey, authorize, fixtureOptions{output: output, delay: delay})
}

// fixtureOptions configures an in-process SSH fixture.  An empty listenAddr
// selects IPv4 loopback on a system-assigned port.
type fixtureOptions struct {
	listenAddr string
	output     string
	delay      time.Duration
}

func startFixtureServerWithOptions(t *testing.T, hostKey gossh.Signer, authorize gossh.PublicKey, opts fixtureOptions) *fixtureServer {
	t.Helper()

	listenAddr := opts.listenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", listenAddr)
	if err != nil {
		t.Fatalf("listen %s: %v", listenAddr, err)
	}

	server := &fixtureServer{
		listener:  listener,
		hostKey:   hostKey,
		authorize: authorize,
		output:    opts.output,
		delay:     opts.delay,
	}
	go server.serve()
	t.Cleanup(func() { _ = listener.Close() })

	return server
}

// skipUnlessIPv6Loopback skips a test only when this machine cannot listen on
// the IPv6 loopback address.
func skipUnlessIPv6Loopback(t *testing.T) {
	t.Helper()

	var lc net.ListenConfig
	probe, err := lc.Listen(t.Context(), "tcp", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback is not available: %v", err)
	}
	if err := probe.Close(); err != nil {
		t.Fatalf("close IPv6 probe listener: %v", err)
	}
}

func (s *fixtureServer) addr() string { return s.listener.Addr().String() }

func (s *fixtureServer) counters() (accepts, auths, execs int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepts, s.authAttempts, s.execCount
}

// executeOutcome is one ExecuteContext result carried back from its goroutine.
type executeOutcome struct {
	result *Result
	err    error
}

// startExecuteContext runs ExecuteContext in the background and returns a
// channel that carries its single outcome.
func startExecuteContext(ctx context.Context, cfg *config.HostConfig, command string) <-chan executeOutcome {
	done := make(chan executeOutcome, 1)
	go func() {
		result, err := ExecuteContext(ctx, cfg, command)
		done <- executeOutcome{result: result, err: err}
	}()
	return done
}

// waitForObserved waits until cond reports the protocol step a cancellation
// test guards, failing the test when the bound passes first.  A fixed
// cancellation deadline can expire before the race-instrumented SSH handshake
// finishes on a loaded host, so these tests wait for the step itself.
func waitForObserved(t *testing.T, what string, bound time.Duration, cond func() bool) {
	t.Helper()

	deadline := time.Now().Add(bound)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", bound, what)
}

// awaitCancelledExecution waits for a background ExecuteContext to report the
// cancellation and checks that it did so promptly.
func awaitCancelledExecution(t *testing.T, done <-chan executeOutcome, cancelledAt time.Time, what string) {
	t.Helper()

	select {
	case outcome := <-done:
		if outcome.err == nil || !strings.Contains(outcome.err.Error(), "command cancelled") {
			t.Fatalf("expected a cancellation error, got %v", outcome.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("ExecuteContext did not return after cancellation of %s", what)
	}
	if elapsed := time.Since(cancelledAt); elapsed > 2*time.Second {
		t.Fatalf("cancellation did not interrupt %s promptly: %s", what, elapsed)
	}
}

func (s *fixtureServer) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}

		s.mu.Lock()
		s.accepts++
		s.mu.Unlock()

		go s.handle(conn)
	}
}

func (s *fixtureServer) handle(conn net.Conn) {
	defer conn.Close()

	serverCfg := &gossh.ServerConfig{
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			s.mu.Lock()
			s.authAttempts++
			s.mu.Unlock()

			if !bytes.Equal(key.Marshal(), s.authorize.Marshal()) {
				return nil, fmt.Errorf("unknown client key")
			}
			return nil, nil
		},
	}
	serverCfg.AddHostKey(s.hostKey)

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
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}

				s.mu.Lock()
				s.execCount++
				s.mu.Unlock()

				_ = req.Reply(true, nil)
				if s.delay > 0 {
					time.Sleep(s.delay)
				}
				_, _ = channel.Write([]byte(s.output))
				_, _ = channel.SendRequest("exit-status", false, gossh.Marshal(struct{ Status uint32 }{0}))
				return
			}
		}()
	}
}

func fixedHostConfig(t *testing.T, addr, keyPath, fingerprint string) *config.HostConfig {
	t.Helper()

	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	return &config.HostConfig{
		ConfigType:         config.ConfigTypeHost,
		Alias:              "fixture-host",
		HostIP:             host,
		SSHPort:            port,
		SSHUser:            "operator",
		AuthMethod:         config.AuthMethodKey,
		KeyPath:            keyPath,
		RuleProfile:        "readonly-safe",
		TimeoutSeconds:     5,
		HostKeyFingerprint: fingerprint,
	}
}

func TestExecuteAcceptsPinnedHostIdentity(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "up 3 days, 2 users")

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))

	result, err := Execute(cfg, "uptime")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.Stdout != "up 3 days, 2 users" {
		t.Fatalf("unexpected stdout: %q", result.Stdout)
	}
	if result.ExitCode != 0 {
		t.Fatalf("unexpected exit code: %d", result.ExitCode)
	}

	_, auths, execs := server.counters()
	if auths != 1 || execs != 1 {
		t.Fatalf("expected one authentication and one exec, got auths=%d execs=%d", auths, execs)
	}
}

func TestExecuteRejectsMismatchedHostIdentityBeforeAuthentication(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	impostorKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "should never run")

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey),
		gossh.FingerprintSHA256(impostorKey.public))

	_, err := Execute(cfg, "uptime")
	if err == nil {
		t.Fatal("expected a host key mismatch error")
	}
	if !strings.Contains(err.Error(), "host key fingerprint mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}

	_, auths, execs := server.counters()
	if auths != 0 {
		t.Fatalf("client credentials reached an unverified server: auths=%d", auths)
	}
	if execs != 0 {
		t.Fatalf("command executed on an unverified server: execs=%d", execs)
	}
}

func TestExecuteRefusesHostWithoutPinnedIdentity(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "should never run")

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), "")

	_, err := Execute(cfg, "uptime")
	if err == nil {
		t.Fatal("expected a missing identity error")
	}
	if !strings.Contains(err.Error(), "has no pinned host key") {
		t.Fatalf("unexpected error: %v", err)
	}

	accepts, auths, execs := server.counters()
	if accepts != 0 || auths != 0 || execs != 0 {
		t.Fatalf("gateway connected without an identity: accepts=%d auths=%d execs=%d", accepts, auths, execs)
	}
}

func TestBuildHostKeyCallbackRejectsInsecureFingerprints(t *testing.T) {
	t.Parallel()

	for _, fingerprint := range []string{
		"",
		"   ",
		"MD5:aa:bb:cc",
		"SHA256:not-base64!!",
		"SHA256:c2hvcnQ=",
	} {
		if _, err := buildHostKeyCallback(fingerprint); err == nil {
			t.Fatalf("expected %q to be rejected", fingerprint)
		}
	}
}

func TestExecuteUsesPinnedHostsForDynamicConfig(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "up 1 day")

	host, portText, err := net.SplitHostPort(server.addr())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	cfg := &config.HostConfig{
		ConfigType:  config.ConfigTypeDynamic,
		Alias:       "linux-dynamic",
		SSHPort:     port,
		SSHUser:     "operator",
		AuthMethod:  config.AuthMethodKey,
		KeyPath:     writeKeyFile(t, clientKey),
		RuleProfile: "readonly-safe",
		PinnedHosts: map[string]string{
			host: gossh.FingerprintSHA256(hostKey.public),
		},
	}
	// executionConfigForRequest copies the config and fills HostIP from the
	// caller's host argument; mirror that here.
	cfg.HostIP = host

	result, err := Execute(cfg, "uptime")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if result.Stdout != "up 1 day" {
		t.Fatalf("unexpected stdout: %q", result.Stdout)
	}
}

func TestExecuteRefusesUnpinnedDynamicHostBeforeDialing(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "should never run")

	host, portText, err := net.SplitHostPort(server.addr())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	cfg := &config.HostConfig{
		ConfigType:  config.ConfigTypeDynamic,
		Alias:       "linux-dynamic",
		HostIP:      host,
		SSHPort:     port,
		SSHUser:     "operator",
		AuthMethod:  config.AuthMethodKey,
		KeyPath:     writeKeyFile(t, clientKey),
		RuleProfile: "readonly-safe",
		PinnedHosts: map[string]string{
			"other-host.example": gossh.FingerprintSHA256(hostKey.public),
		},
	}

	_, err = Execute(cfg, "uptime")
	if err == nil {
		t.Fatal("expected an unpinned host error")
	}
	if !strings.Contains(err.Error(), "has no pinned host key") {
		t.Fatalf("unexpected error: %v", err)
	}

	accepts, _, execs := server.counters()
	if accepts != 0 || execs != 0 {
		t.Fatalf("gateway dialed an unpinned host: accepts=%d execs=%d", accepts, execs)
	}
}

func TestExecuteConnectsToIPv6FixedHostWithAnySpelling(t *testing.T) {
	t.Parallel()

	skipUnlessIPv6Loopback(t)
	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServerWithOptions(t, hostKey.signer, clientKey.public, fixtureOptions{
		listenAddr: "[::1]:0",
		output:     "up 4 days",
	})
	keyPath := writeKeyFile(t, clientKey)
	fingerprint := gossh.FingerprintSHA256(hostKey.public)

	for _, hostIP := range []string{"::1", "[::1]", "0:0:0:0:0:0:0:1", "[0:0:0:0:0:0:0:1]"} {
		cfg := fixedHostConfig(t, server.addr(), keyPath, fingerprint)
		cfg.HostIP = hostIP

		result, err := Execute(cfg, "uptime")
		if err != nil {
			t.Fatalf("execute with host_ip %q: %v", hostIP, err)
		}
		if result.Stdout != "up 4 days" {
			t.Fatalf("unexpected stdout for host_ip %q: %q", hostIP, result.Stdout)
		}
	}
}

func TestExecuteMatchesIPv6PinnedHostAcrossSpellings(t *testing.T) {
	t.Parallel()

	skipUnlessIPv6Loopback(t)
	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServerWithOptions(t, hostKey.signer, clientKey.public, fixtureOptions{
		listenAddr: "[::1]:0",
		output:     "up 5 days",
	})
	keyPath := writeKeyFile(t, clientKey)
	_, portText, err := net.SplitHostPort(server.addr())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	fingerprint := gossh.FingerprintSHA256(hostKey.public)
	for _, hostIP := range []string{"::1", "[::1]", "0000:0000:0000:0000:0000:0000:0000:0001"} {
		cfg := &config.HostConfig{
			ConfigType:  config.ConfigTypeDynamic,
			Alias:       "ipv6-dynamic",
			HostIP:      hostIP,
			SSHPort:     port,
			SSHUser:     "operator",
			AuthMethod:  config.AuthMethodKey,
			KeyPath:     keyPath,
			RuleProfile: "readonly-safe",
			PinnedHosts: map[string]string{
				"[0:0:0:0:0:0:0:1]": fingerprint,
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate dynamic config: %v", err)
		}

		result, err := Execute(cfg, "uptime")
		if err != nil {
			t.Fatalf("execute with host_ip %q: %v", hostIP, err)
		}
		if result.Stdout != "up 5 days" {
			t.Fatalf("unexpected stdout for host_ip %q: %q", hostIP, result.Stdout)
		}
	}
}

func TestExecuteRefusesUnpinnedIPv6HostBeforeDialing(t *testing.T) {
	t.Parallel()

	skipUnlessIPv6Loopback(t)
	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServerWithOptions(t, hostKey.signer, clientKey.public, fixtureOptions{
		listenAddr: "[::1]:0",
		output:     "should never run",
	})
	keyPath := writeKeyFile(t, clientKey)
	_, portText, err := net.SplitHostPort(server.addr())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}

	cfg := &config.HostConfig{
		ConfigType:  config.ConfigTypeDynamic,
		Alias:       "ipv6-dynamic",
		HostIP:      "[0:0:0:0:0:0:0:1]",
		SSHPort:     port,
		SSHUser:     "operator",
		AuthMethod:  config.AuthMethodKey,
		KeyPath:     keyPath,
		RuleProfile: "readonly-safe",
		PinnedHosts: map[string]string{
			"2001:db8::10": gossh.FingerprintSHA256(hostKey.public),
		},
	}

	_, err = Execute(cfg, "uptime")
	if err == nil {
		t.Fatal("expected an unpinned host error")
	}
	if !strings.Contains(err.Error(), "has no pinned host key") {
		t.Fatalf("unexpected error: %v", err)
	}

	accepts, auths, execs := server.counters()
	if accepts != 0 || auths != 0 || execs != 0 {
		t.Fatalf("gateway dialed an unpinned IPv6 host: accepts=%d auths=%d execs=%d", accepts, auths, execs)
	}
}

func TestExecuteContextCancelsRunningCommand(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServerWithDelay(t, hostKey.signer, clientKey.public, "late output", 3*time.Second)

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.MaxOutputBytes = config.DefaultMaxOutputBytes
	cfg.TimeoutSeconds = 10

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startExecuteContext(ctx, cfg, "uptime")

	waitForObserved(t, "the command to start", 5*time.Second, func() bool {
		_, _, execs := server.counters()
		return execs == 1
	})
	cancelledAt := time.Now()
	cancel()
	awaitCancelledExecution(t, done, cancelledAt, "the command")

	_, _, execs := server.counters()
	if execs != 1 {
		t.Fatalf("expected exactly one aborted exec, got %d", execs)
	}
}

// startSilentPeer accepts TCP connections and never sends a byte.
func startSilentPeer(t *testing.T) string {
	t.Helper()

	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
		}
	}()

	return listener.Addr().String()
}

// stallStage selects where the stalled SSH peer stops answering.
type stallStage int

const (
	stallSessionOpen stallStage = iota
	stallExecReply
)

// startStalledSSHPeer completes the SSH handshake and then stops answering at
// the selected stage.
func startStalledSSHPeer(t *testing.T, hostKey gossh.Signer, stage stallStage) string {
	t.Helper()

	var lc net.ListenConfig
	listener, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()

			go func(c net.Conn) {
				serverCfg := &gossh.ServerConfig{
					PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) {
						return nil, nil
					},
				}
				serverCfg.AddHostKey(hostKey)

				_, chans, reqs, err := gossh.NewServerConn(c, serverCfg)
				if err != nil {
					return
				}
				go gossh.DiscardRequests(reqs)

				if stage == stallSessionOpen {
					for range chans {
						// Hold the channel open without answering it.
					}
					return
				}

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
					go func() {
						defer channel.Close()
						for range requests {
							// Read the exec request without replying so Start waits.
						}
					}()
				}
			}(conn)
		}
	}()

	return listener.Addr().String()
}

func TestExecuteContextBoundsSilentPeerDuringHandshake(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	addr := startSilentPeer(t)

	cfg := fixedHostConfig(t, addr, writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.TimeoutSeconds = 1

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	_, err := ExecuteContext(ctx, cfg, "uptime")
	if err == nil {
		t.Fatal("expected an error from an unresponsive peer")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("connection setup was not bounded: %s", elapsed)
	}
}

func TestExecuteContextCancelsSilentPeerDuringHandshake(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	addr := startSilentPeer(t)

	cfg := fixedHostConfig(t, addr, writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.TimeoutSeconds = 5

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := ExecuteContext(ctx, cfg, "uptime")
	if err == nil || !strings.Contains(err.Error(), "command cancelled") {
		t.Fatalf("expected cancellation error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("cancellation did not interrupt connection setup promptly: %s", elapsed)
	}
}

func TestExecuteBoundsSessionSetup(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	addr := startStalledSSHPeer(t, hostKey.signer, stallSessionOpen)

	cfg := fixedHostConfig(t, addr, writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.TimeoutSeconds = 1

	start := time.Now()
	_, err := Execute(cfg, "uptime")
	if err == nil {
		t.Fatal("expected an error when the peer stops answering")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("session setup was not bounded: %s", elapsed)
	}
}

func TestExecuteBoundsSessionStart(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	addr := startStalledSSHPeer(t, hostKey.signer, stallExecReply)

	cfg := fixedHostConfig(t, addr, writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.TimeoutSeconds = 1

	start := time.Now()
	_, err := Execute(cfg, "uptime")
	if err == nil || !strings.Contains(err.Error(), "session.Start") {
		t.Fatalf("expected a session start error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("session start was not bounded: %s", elapsed)
	}
}

func TestExecuteContextBoundsCommandDuration(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServerWithDelay(t, hostKey.signer, clientKey.public, "late output", 3*time.Second)

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.TimeoutSeconds = 5
	cfg.CommandTimeoutSeconds = 1

	start := time.Now()
	_, err := ExecuteContext(context.Background(), cfg, "uptime")
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected a command timeout error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("command duration was not bounded: %s", elapsed)
	}

	_, _, execs := server.counters()
	if execs != 1 {
		t.Fatalf("expected exactly one exec, got %d", execs)
	}
}

func TestExecuteContextHonoursPreCancelledContext(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "should never run")

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := ExecuteContext(ctx, cfg, "uptime")
	if err == nil || !strings.Contains(err.Error(), "command cancelled") {
		t.Fatalf("expected cancellation error, got %v", err)
	}

	accepts, _, execs := server.counters()
	if accepts != 0 || execs != 0 {
		t.Fatalf("cancelled request reached the host: accepts=%d execs=%d", accepts, execs)
	}
}

func TestOperationErrorNamesStepOrReportsCancellation(t *testing.T) {
	t.Parallel()

	live := operationError(context.Background(), "new SSH session", errors.New("EOF"))
	if live.Error() != "new SSH session: EOF" {
		t.Fatalf("unexpected step error: %v", live)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	closed := operationError(ctx, "clear SSH connection deadline", errors.New("use of closed network connection"))
	if !strings.Contains(closed.Error(), "command cancelled") {
		t.Fatalf("expected a cancellation error, got %v", closed)
	}
	if !errors.Is(closed, context.Canceled) {
		t.Fatalf("cancellation error does not wrap the context error: %v", closed)
	}
}

func TestExecuteCapsCapturedOutputAtConfiguredLimit(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, strings.Repeat("A", 4096))

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.MaxOutputBytes = 512

	result, err := Execute(cfg, "uptime")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if len(result.Stdout) != 512 {
		t.Fatalf("expected stdout capped at 512 bytes, got %d", len(result.Stdout))
	}
	if !result.StdoutTruncated {
		t.Fatal("expected stdout to be marked truncated")
	}
	if result.StderrTruncated {
		t.Fatal("expected stderr not to be marked truncated")
	}
}
