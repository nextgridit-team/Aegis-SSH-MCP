package ssh

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

func TestProbeAcceptsPinnedIdentityWithoutRunningACommand(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "never sent")
	fingerprint := gossh.FingerprintSHA256(hostKey.public)
	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), fingerprint)

	result := ProbeContext(t.Context(), cfg, cfg.HostIP)
	if result.PortErr != nil || result.HostKeyErr != nil || result.AuthErr != nil {
		t.Fatalf("expected a clean probe, got %+v", result)
	}
	if !result.PortReachable || !result.HostKeyOK || !result.AuthOK {
		t.Fatalf("expected every stage to pass: %+v", result)
	}
	if result.PresentedFingerprint != fingerprint {
		t.Fatalf("presented fingerprint = %q, want %q", result.PresentedFingerprint, fingerprint)
	}
	accepts, auths, execs := server.counters()
	if accepts != 1 || auths != 1 {
		t.Fatalf("expected one connection and one authentication, got accepts=%d auths=%d", accepts, auths)
	}
	if execs != 0 {
		t.Fatalf("probe ran %d command(s), want none", execs)
	}
}

func TestProbeReportsChangedHostKeyBeforeAuthentication(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	otherKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "")
	actual := gossh.FingerprintSHA256(hostKey.public)
	want := gossh.FingerprintSHA256(otherKey.public)
	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), want)

	result := ProbeContext(t.Context(), cfg, cfg.HostIP)
	if !result.PortReachable {
		t.Fatalf("expected the port to be reachable: %+v", result)
	}
	if result.HostKeyOK || !errors.Is(result.HostKeyErr, ErrHostKeyMismatch) {
		t.Fatalf("expected a host key mismatch, got %+v", result)
	}
	if result.PresentedFingerprint != actual {
		t.Fatalf("presented fingerprint = %q, want %q", result.PresentedFingerprint, actual)
	}
	if result.AuthOK || result.AuthErr != nil {
		t.Fatalf("expected no authentication attempt after a key mismatch: %+v", result)
	}
	_, auths, execs := server.counters()
	if auths != 0 || execs != 0 {
		t.Fatalf("credentials reached the server after a key mismatch: auths=%d execs=%d", auths, execs)
	}
}

func TestProbeReportsRejectedCredential(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	authorized := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, authorized.public, "")
	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))

	result := ProbeContext(t.Context(), cfg, cfg.HostIP)
	if !result.PortReachable || !result.HostKeyOK {
		t.Fatalf("expected port and host key checks to pass: %+v", result)
	}
	if result.AuthOK || result.AuthErr == nil {
		t.Fatalf("expected sign-in to fail: %+v", result)
	}
	if !strings.Contains(result.AuthErr.Error(), "did not accept the configured sign-in") {
		t.Fatalf("unexpected sign-in error: %v", result.AuthErr)
	}
	_, auths, execs := server.counters()
	if auths == 0 || execs != 0 {
		t.Fatalf("expected one or more auth attempts and no exec, got auths=%d execs=%d", auths, execs)
	}
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()

	var lc net.ListenConfig
	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	return listener
}

func TestProbeReportsUnreachablePort(t *testing.T) {
	t.Parallel()

	listener := listenLoopback(t)
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	cfg := fixedHostConfig(t, addr, writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	result := ProbeContext(t.Context(), cfg, cfg.HostIP)
	if result.PortReachable {
		t.Fatalf("expected an unreachable port: %+v", result)
	}
	if result.PortErr == nil {
		t.Fatal("expected a port error")
	}
}

func TestProbeStopsAtTheHostTimeLimit(t *testing.T) {
	t.Parallel()

	listener := listenLoopback(t)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		<-t.Context().Done()
		_ = conn.Close()
	}()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	cfg := fixedHostConfig(t, listener.Addr().String(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	cfg.TimeoutSeconds = 1

	started := time.Now()
	result := ProbeContext(t.Context(), cfg, cfg.HostIP)
	elapsed := time.Since(started)
	if !result.PortReachable {
		t.Fatalf("expected the port to be reachable: %+v", result)
	}
	if result.HostKeyErr == nil || !strings.Contains(result.HostKeyErr.Error(), "limit for this host") {
		t.Fatalf("expected a time limit failure, got %+v", result)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("probe took %s with a 1s limit", elapsed)
	}
}

func TestProbeReportsUnusableKeyWithoutLeakingItsPath(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "")
	cfg := fixedHostConfig(t, server.addr(), "/private/path/missing-key", gossh.FingerprintSHA256(hostKey.public))

	result := ProbeContext(t.Context(), cfg, cfg.HostIP)
	if !result.PortReachable || !result.HostKeyOK {
		t.Fatalf("expected port and host key checks to pass: %+v", result)
	}
	if result.AuthOK || result.AuthErr == nil {
		t.Fatalf("expected the sign-in check to fail: %+v", result)
	}
	if strings.Contains(result.AuthErr.Error(), "/private/path") {
		t.Fatalf("sign-in error leaked the key path: %v", result.AuthErr)
	}
	if !strings.Contains(result.AuthErr.Error(), "configured private key") {
		t.Fatalf("unexpected sign-in error: %v", result.AuthErr)
	}
}

func TestProbeHonoursCallerCancellation(t *testing.T) {
	t.Parallel()

	listener := listenLoopback(t)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		<-t.Context().Done()
		_ = conn.Close()
	}()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	cfg := fixedHostConfig(t, listener.Addr().String(), writeKeyFile(t, clientKey), gossh.FingerprintSHA256(hostKey.public))
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	result := ProbeContext(ctx, cfg, cfg.HostIP)
	if result.HostKeyErr == nil {
		t.Fatalf("expected a cancelled probe to fail: %+v", result)
	}
}
