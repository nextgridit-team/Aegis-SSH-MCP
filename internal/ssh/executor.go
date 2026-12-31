// Package ssh provides a thin, security-hardened SSH execution layer.
//
// Design decisions:
//   - Uses ssh.Session.Run() exclusively — no interactive shell, no PTY.
//     This eliminates an entire class of session-hijacking attacks.
//   - Private key permissions are checked before the key is read.
//   - Every connection requires a pinned host key fingerprint.  A host without
//     one, or a server presenting a different key, aborts the handshake before
//     authentication, so credentials are never sent to an unverified peer.
//   - Output redaction is applied after execution so sensitive strings are
//     never returned to the LLM context window.
package ssh

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"aegis-ssh-mcp/internal/config"

	gossh "golang.org/x/crypto/ssh"
)

// Result holds the captured output of a single remote command.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int

	// StdoutTruncated and StderrTruncated report that the stream exceeded the
	// configured max_output_bytes cap and was cut off at capture time.
	StdoutTruncated bool
	StderrTruncated bool
}

// Execute opens a connection to the host described by cfg, runs command in a
// single non-interactive session and returns the captured output.
// It never leaves an open session regardless of outcome.
func Execute(cfg *config.HostConfig, command string) (*Result, error) {
	return ExecuteContext(context.Background(), cfg, command)
}

// ExecuteContext behaves like Execute but aborts the connection and session
// when ctx is cancelled, so a client disconnect cannot leave a command running.
func ExecuteContext(ctx context.Context, cfg *config.HostConfig, command string) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("command cancelled: %w", err)
	}

	fingerprint, err := cfg.FingerprintFor(cfg.HostIP)
	if err != nil {
		return nil, err
	}

	sshCfg, err := buildClientConfig(cfg, fingerprint)
	if err != nil {
		return nil, fmt.Errorf("build SSH config: %w", err)
	}

	addr := net.JoinHostPort(config.NormalizeHost(cfg.HostIP), strconv.Itoa(cfg.SSHPort))
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = config.DefaultTimeoutSeconds * time.Second
	}
	commandTimeout := time.Duration(cfg.CommandTimeoutSeconds) * time.Second
	if commandTimeout <= 0 {
		commandTimeout = config.DefaultCommandTimeoutSeconds * time.Second
	}

	// ── TCP dial ────────────────────────────────────────────────────────────
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, operationError(ctx, "TCP dial "+addr, err)
	}

	// Close the connection when the caller's context ends so a stalled
	// handshake or session setup returns promptly.
	stopCancel := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	defer stopCancel()

	// ── SSH handshake ───────────────────────────────────────────────────────
	if err := setConnDeadline(rawConn, timeout); err != nil {
		_ = rawConn.Close()
		return nil, operationError(ctx, "SSH handshake with "+addr, err)
	}
	sshConn, chans, reqs, err := gossh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, operationError(ctx, "SSH handshake with "+addr, err)
	}
	client := gossh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	// ── Session ─────────────────────────────────────────────────────────────
	// Session setup is bounded by the same connection deadline; the deadline
	// is cleared once the command has started so only the command time limit
	// and the caller's context apply from then on.
	if err := setConnDeadline(rawConn, timeout); err != nil {
		return nil, operationError(ctx, "new SSH session", err)
	}
	session, err := client.NewSession()
	if err != nil {
		return nil, operationError(ctx, "new SSH session", err)
	}
	defer session.Close()

	limit := cfg.MaxOutputBytes
	if limit <= 0 {
		limit = config.DefaultMaxOutputBytes
	}
	stdoutBuf := newLimitedBuffer(limit)
	stderrBuf := newLimitedBuffer(limit)
	session.Stdout = stdoutBuf
	session.Stderr = stderrBuf

	if err := session.Start(command); err != nil {
		return nil, operationError(ctx, "session.Start", err)
	}
	if err := rawConn.SetDeadline(time.Time{}); err != nil {
		return nil, operationError(ctx, "clear SSH connection deadline", err)
	}

	waitCh := make(chan error, 1)
	cmdCtx, cancelCmd := context.WithTimeout(ctx, commandTimeout)
	defer cancelCmd()
	go func() { waitCh <- session.Wait() }()

	var runErr error
	select {
	case runErr = <-waitCh:
	case <-cmdCtx.Done():
		// Closing the connection tears down the session even when the peer
		// has stopped reading, and the bounded wait keeps a wedged transport
		// from pinning the handler goroutine.
		_ = client.Close()
		_ = session.Close()
		select {
		case err := <-waitCh:
			// The wait result after teardown is intentionally discarded.
			_ = err
		case <-time.After(2 * time.Second):
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("command cancelled: %w", ctxErr)
		}
		return nil, fmt.Errorf("command timed out after %s", commandTimeout)
	}
	if runErr != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("command cancelled: %w", ctx.Err())
	}

	exitCode := 0
	if runErr != nil {
		// A non-zero exit code is not an executor error; propagate it normally.
		if exitErr, ok := runErr.(*gossh.ExitError); ok {
			exitCode = exitErr.ExitStatus()
		} else {
			return nil, fmt.Errorf("session.Run: %w", runErr)
		}
	}

	stdout := stdoutBuf.String()
	stderr := stderrBuf.String()

	// ── Output redaction ────────────────────────────────────────────────────
	if cfg.RedactionEnabled && len(cfg.RedactionPatterns) > 0 {
		if stdout, err = applyRedaction(stdout, cfg.RedactionPatterns); err != nil {
			return nil, fmt.Errorf("apply output redaction to stdout: %w", err)
		}
		if stderr, err = applyRedaction(stderr, cfg.RedactionPatterns); err != nil {
			return nil, fmt.Errorf("apply output redaction to stderr: %w", err)
		}
	}

	return &Result{
		Stdout:          stdout,
		Stderr:          stderr,
		ExitCode:        exitCode,
		StdoutTruncated: stdoutBuf.truncated,
		StderrTruncated: stderrBuf.truncated,
	}, nil
}

// operationError names the connection or session step that failed.  When the
// caller's context has ended, it reports caller cancellation instead: the
// connection is closed by the cancellation handler, so a socket or handshake
// error seen afterwards is a consequence of the cancellation.
func operationError(ctx context.Context, operation string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("command cancelled: %w", ctxErr)
	}
	return fmt.Errorf("%s: %w", operation, err)
}

// setConnDeadline bounds one connection setup step by the configured timeout.
// Caller cancellation is handled by closing the connection.
func setConnDeadline(conn net.Conn, timeout time.Duration) error {
	return conn.SetDeadline(time.Now().Add(timeout))
}

// limitedBuffer keeps at most limit bytes written to it and records whether
// anything was dropped.  It always reports a full write so the remote command
// never blocks on a full pipe because of the local capture cap.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newLimitedBuffer(limit int) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		n := len(p)
		if n > remaining {
			n = remaining
		}
		b.buf.Write(p[:n])
	}
	if len(p) > remaining {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// buildClientConfig assembles a gossh.ClientConfig from a HostConfig.
func buildClientConfig(cfg *config.HostConfig, fingerprint string) (*gossh.ClientConfig, error) {
	var authMethods []gossh.AuthMethod

	switch cfg.AuthMethod {
	case config.AuthMethodKey:
		signer, err := loadPrivateKey(cfg.KeyPath)
		if err != nil {
			return nil, err
		}
		authMethods = append(authMethods, gossh.PublicKeys(signer))

	case config.AuthMethodPassword:
		authMethods = append(authMethods, gossh.Password(cfg.Password))

	default:
		return nil, fmt.Errorf("unsupported auth_method: %q", cfg.AuthMethod)
	}

	hostKeyCallback, err := buildHostKeyCallback(fingerprint)
	if err != nil {
		return nil, err
	}

	return &gossh.ClientConfig{
		User:            cfg.SSHUser,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         time.Duration(cfg.TimeoutSeconds) * time.Second,
	}, nil
}

// loadPrivateKey reads and parses a PEM-encoded private key, enforcing that
// the key file permissions are not world- or group-readable.
func loadPrivateKey(path string) (gossh.Signer, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat key %s: %w", path, err)
	}

	// Reject keys accessible by group or others (must be 0600 or 0400).
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf(
			"insecure permissions %04o on key %s — expected 0600 or 0400",
			info.Mode().Perm(), path,
		)
	}

	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", path, err)
	}

	signer, err := gossh.ParsePrivateKey(pemData)
	if err != nil {
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}

	return signer, nil
}

// buildHostKeyCallback returns a host-key verification callback that accepts
// exactly one pinned SHA256 fingerprint.
//
// There is no insecure fallback: an empty or malformed fingerprint is an
// error, so a config that lost its pin cannot silently degrade to trust-on-
// first-use.
func buildHostKeyCallback(fingerprint string) (gossh.HostKeyCallback, error) {
	if err := config.ValidateFingerprint(fingerprint); err != nil {
		return nil, fmt.Errorf("host identity verification is required: %w", err)
	}

	want := strings.TrimSpace(fingerprint)
	return func(_ string, _ net.Addr, key gossh.PublicKey) error {
		got := gossh.FingerprintSHA256(key)
		if got != want {
			return fmt.Errorf("host key fingerprint mismatch: want %s got %s", want, got)
		}
		return nil
	}, nil
}

// applyRedaction applies each pattern as a regex substitution, replacing any
// match with "[REDACTED]".  A pattern that does not compile returns an error so
// output is never returned without the requested redaction.
func applyRedaction(text string, patterns []string) (string, error) {
	result := text

	for _, raw := range patterns {
		re, err := regexp.Compile(raw)
		if err != nil {
			return "", fmt.Errorf("invalid redaction pattern %q: %w", raw, err)
		}
		result = re.ReplaceAllString(result, "[REDACTED]")
	}
	return result, nil
}
