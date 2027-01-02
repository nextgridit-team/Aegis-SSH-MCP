package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"aegis-ssh-mcp/internal/config"

	gossh "golang.org/x/crypto/ssh"
)

// ErrHostKeyMismatch reports that the server presented a host key that does
// not match the pinned fingerprint.
var ErrHostKeyMismatch = errors.New("host key fingerprint mismatch")

// ProbeResult records how far a connection probe reached for one host.
// HostKeyOK and AuthOK both being true together with AuthErr unset means the
// pinned key and the configured credential were accepted.  No SSH session is
// opened and no command runs.
type ProbeResult struct {
	PortReachable        bool
	PortErr              error
	HostKeyOK            bool
	PresentedFingerprint string
	HostKeyErr           error
	AuthOK               bool
	AuthErr              error
}

type probeSetup struct {
	addr        string
	fingerprint string
	auth        []gossh.AuthMethod
	authErr     error
	timeout     time.Duration
}

type hostKeyCapture struct {
	want      string
	presented string
	mismatch  bool
}

// ProbeContext opens a TCP connection to host, verifies the pinned host key
// and authenticates the configured credential, then closes the connection.
// It never starts a session or runs a command on the host.  The connection
// steps are bounded by the host's timeout_seconds and by ctx cancellation.
func ProbeContext(ctx context.Context, cfg *config.HostConfig, host string) ProbeResult {
	fingerprint, err := cfg.FingerprintFor(host)
	if err != nil {
		return ProbeResult{HostKeyErr: err}
	}
	auth, authErr := probeAuthMethods(cfg)
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = time.Duration(config.DefaultTimeoutSeconds) * time.Second
	}
	addr := net.JoinHostPort(config.NormalizeHost(host), strconv.Itoa(cfg.SSHPort))

	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return ProbeResult{PortErr: probeStepError(ctx, timeout, err)}
	}
	defer func() { _ = rawConn.Close() }()

	result := ProbeResult{PortReachable: true}
	setup := probeSetup{
		addr:        addr,
		fingerprint: fingerprint,
		auth:        auth,
		authErr:     authErr,
		timeout:     timeout,
	}
	probeHandshake(ctx, cfg, rawConn, setup, &result)
	return result
}

func probeHandshake(ctx context.Context, cfg *config.HostConfig, conn net.Conn, setup probeSetup, result *ProbeResult) {
	if err := conn.SetDeadline(time.Now().Add(setup.timeout)); err != nil {
		result.HostKeyErr = fmt.Errorf("set connection deadline: %w", err)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	capture := &hostKeyCapture{want: setup.fingerprint}
	clientCfg := &gossh.ClientConfig{
		User:            cfg.SSHUser,
		Auth:            setup.auth,
		HostKeyCallback: capture.callback,
		Timeout:         setup.timeout,
	}
	sshConn, chans, reqs, err := gossh.NewClientConn(conn, setup.addr, clientCfg)
	if err != nil {
		classifyProbeFailure(ctx, err, capture, setup, result)
		return
	}
	client := gossh.NewClient(sshConn, chans, reqs)
	_ = client.Close()

	result.PresentedFingerprint = capture.presented
	result.HostKeyOK = true
	result.AuthOK = true
}

func classifyProbeFailure(ctx context.Context, err error, capture *hostKeyCapture, setup probeSetup, result *ProbeResult) {
	result.PresentedFingerprint = capture.presented
	if capture.mismatch {
		result.HostKeyErr = ErrHostKeyMismatch
		return
	}
	if capture.presented == "" {
		result.HostKeyErr = probeStepError(ctx, setup.timeout, err)
		return
	}
	result.HostKeyOK = true
	if setup.authErr != nil {
		result.AuthErr = setup.authErr
		return
	}
	result.AuthErr = probeStepError(ctx, setup.timeout, err)
}

func (c *hostKeyCapture) callback(_ string, _ net.Addr, key gossh.PublicKey) error {
	c.presented = gossh.FingerprintSHA256(key)
	if c.presented != c.want {
		c.mismatch = true
		return ErrHostKeyMismatch
	}
	return nil
}

func probeAuthMethods(cfg *config.HostConfig) ([]gossh.AuthMethod, error) {
	switch cfg.AuthMethod {
	case config.AuthMethodKey:
		signer, err := loadPrivateKey(cfg.KeyPath)
		if err != nil {
			return nil, errors.New(
				"the configured private key could not be loaded: check key_path, that its mode is 0600 or 0400, and that it is a valid private key",
			)
		}
		return []gossh.AuthMethod{gossh.PublicKeys(signer)}, nil
	case config.AuthMethodPassword:
		return []gossh.AuthMethod{gossh.Password(cfg.Password)}, nil
	default:
		return nil, fmt.Errorf("unsupported auth_method %q", cfg.AuthMethod)
	}
}

func probeStepError(ctx context.Context, timeout time.Duration, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return fmt.Errorf("did not finish within the %s limit for this host", timeout)
		}
		return fmt.Errorf("cancelled: %w", ctxErr)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("did not finish within the %s limit for this host", timeout)
	}
	if isAuthFailure(err) {
		return fmt.Errorf("the server did not accept the configured sign-in: %w", err)
	}
	return err
}

func isAuthFailure(err error) bool {
	var authErr *gossh.ServerAuthError
	if errors.As(err, &authErr) {
		return true
	}
	text := err.Error()
	return strings.Contains(text, "unable to authenticate") ||
		strings.Contains(text, "no supported methods remain")
}
