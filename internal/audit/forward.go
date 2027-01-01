package audit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// forwardQueueSize bounds the records waiting for the syslog receiver.
	// A full queue drops the new record instead of blocking the caller or
	// growing memory.
	forwardQueueSize = 256
	// forwardConnectTimeout bounds the TCP dial and TLS handshake.
	forwardConnectTimeout = 2 * time.Second
	// forwardWriteTimeout bounds one write to the receiver.
	forwardWriteTimeout = 2 * time.Second
	// forwardLossReportInterval bounds how long a loss count can wait for the
	// next report while the connection is up and records are arriving.
	forwardLossReportInterval = 250 * time.Millisecond
	// forwardInitialBackoff and forwardMaxBackoff bound the reconnect wait.
	forwardInitialBackoff = 50 * time.Millisecond
	forwardMaxBackoff     = time.Second

	envSyslogAddr   = "AEGIS_AUDIT_SYSLOG_ADDR"
	envSyslogPlain  = "AEGIS_AUDIT_SYSLOG_PLAIN"
	envSyslogCAFile = "AEGIS_AUDIT_SYSLOG_CA_FILE"
)

// ForwardConfig holds the optional syslog copy settings for audit records.
// An empty Addr turns forwarding off, which is the default.
type ForwardConfig struct {
	// Addr is the receiver's host:port address.  TLS is used unless PlainTCP
	// is set, and PlainTCP is accepted only for a loopback receiver.
	Addr string
	// PlainTCP sends cleartext syslog to a receiver on this machine.  It is
	// refused for any receiver that is not a loopback address.
	PlainTCP bool
	// CAFile is an optional PEM file with the CA certificates that verify the
	// receiver's certificate.  The system roots are used when it is empty.
	CAFile string
}

// LoadForwardConfig reads the optional syslog forwarding settings from getenv.
// It returns a disabled configuration when AEGIS_AUDIT_SYSLOG_ADDR is empty.
// Error messages name the setting without repeating its value.
func LoadForwardConfig(getenv func(string) string) (ForwardConfig, error) {
	cfg := ForwardConfig{
		Addr:   strings.TrimSpace(getenv(envSyslogAddr)),
		CAFile: strings.TrimSpace(getenv(envSyslogCAFile)),
	}
	plain, err := parseEnvBool(getenv, envSyslogPlain)
	if err != nil {
		return ForwardConfig{}, err
	}
	cfg.PlainTCP = plain
	if cfg.Addr == "" {
		if cfg.PlainTCP || cfg.CAFile != "" {
			return ForwardConfig{}, fmt.Errorf(
				"%s must be set when %s or %s is set",
				envSyslogAddr, envSyslogPlain, envSyslogCAFile,
			)
		}
		return cfg, nil
	}
	if _, err := validateForwardConfig(cfg); err != nil {
		return ForwardConfig{}, err
	}
	return cfg, nil
}

// parseEnvBool reads a boolean environment setting, treating an empty value
// as false.
func parseEnvBool(getenv func(string) string, key string) (bool, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("invalid boolean value for %s", key)
	}
	return value, nil
}

// forwardHost validates a receiver address and returns its host.  It accepts
// only a plain host name or IP address with a TCP port, so an address can
// never carry user information that an error message might echo.
func forwardHost(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || !validForwardHost(host) {
		return "", fmt.Errorf("%s must be a host:port address for the syslog receiver", envSyslogAddr)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", fmt.Errorf("%s must use a TCP port between 1 and 65535", envSyslogAddr)
	}
	return host, nil
}

// validForwardHost accepts a host name or IP literal without spaces, user
// information or control characters.
func validForwardHost(host string) bool {
	if len(host) > 255 {
		return false
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == ':', r == '_':
		default:
			return false
		}
	}
	return true
}

// isLoopbackHost reports whether host names this machine.  Only a loopback
// literal or the name "localhost" counts, so a name that resolves elsewhere
// cannot unlock cleartext forwarding.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Forwarder sends a copy of every audit record to a syslog receiver over TLS
// from a bounded queue.  A slow or unavailable receiver never blocks a caller
// and never makes memory grow.
type Forwarder struct {
	addr      string
	tlsConfig *tls.Config
	fields    syslogFields
	queue     chan []byte
	dropped   atomic.Uint64

	ctx    context.Context
	cancel context.CancelFunc

	startOnce sync.Once
	stopOnce  sync.Once
	started   atomic.Bool
	doneCh    chan struct{}

	reportMu sync.RWMutex
	reporter func(Entry)
}

// NewForwarder validates cfg, loads the receiver trust roots and returns a
// forwarder that is started by Start.  The receiver certificate is always
// verified; there is no setting that turns the check off.
func NewForwarder(cfg ForwardConfig) (*Forwarder, error) {
	host, err := validateForwardConfig(cfg)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := buildTLSConfig(cfg, host)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background()) //nolint:gosec // cancel is stored on the forwarder and called by Stop
	return &Forwarder{
		addr:      cfg.Addr,
		tlsConfig: tlsConfig,
		fields:    newSyslogFields(),
		queue:     make(chan []byte, forwardQueueSize),
		ctx:       ctx,
		cancel:    cancel,
		doneCh:    make(chan struct{}),
	}, nil
}

// validateForwardConfig returns the receiver host after checking cfg.
func validateForwardConfig(cfg ForwardConfig) (string, error) {
	host, err := forwardHost(cfg.Addr)
	if err != nil {
		return "", err
	}
	if cfg.PlainTCP && !isLoopbackHost(host) {
		return "", fmt.Errorf(
			"%s is only allowed when %s names a receiver on this machine",
			envSyslogPlain, envSyslogAddr,
		)
	}
	return host, nil
}

// buildTLSConfig builds the client TLS configuration.  Verification is always
// enabled; only the trust roots and the expected server name are configured.
func buildTLSConfig(cfg ForwardConfig, host string) (*tls.Config, error) {
	if cfg.PlainTCP {
		return nil, nil
	}
	pool, err := loadRootPool(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		RootCAs:    pool,
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}, nil
}

// loadRootPool reads the optional CA bundle.  A missing or unparsable bundle
// is an error; the path and its contents are not repeated in the error text.
func loadRootPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // the CA file path is operator configuration, not request input
	if err != nil {
		return nil, fmt.Errorf("cannot read %s", envSyslogCAFile)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s does not contain a PEM certificate", envSyslogCAFile)
	}
	return pool, nil
}

// setReporter registers the local-only sink used for forwarding status entries.
func (f *Forwarder) setReporter(report func(Entry)) {
	f.reportMu.Lock()
	f.reporter = report
	f.reportMu.Unlock()
}

// report sends a local-only status entry to the reporter registered on the
// logger.
func (f *Forwarder) report(entry Entry) {
	f.reportMu.RLock()
	report := f.reporter
	f.reportMu.RUnlock()
	if report != nil {
		report(entry)
	}
}

// Start runs the forwarder loop once.
func (f *Forwarder) Start() {
	f.startOnce.Do(func() {
		f.started.Store(true)
		go f.run()
	})
}

// Stop cancels any pending wait and waits for the loop to exit.  Records
// still queued are dropped when the process stops.
func (f *Forwarder) Stop() {
	f.stopOnce.Do(f.cancel)
	if f.started.Load() {
		<-f.doneCh
	}
}

// enqueue formats one audit record as an RFC 5424 message and offers it to the
// bounded queue.  It never blocks; a full queue records a drop and returns
// false.
func (f *Forwarder) enqueue(record []byte, at time.Time, decision string) bool {
	frame := octetCountFrame(syslogMessage(f.fields, at, decision, record))
	select {
	case f.queue <- frame:
		return true
	default:
		f.dropped.Add(1)
		return false
	}
}

// forwardRunState carries the retry state between connection attempts.
type forwardRunState struct {
	backoff         time.Duration
	pending         []byte
	failureReported bool
}

// run connects, sends queued records and reconnects with bounded backoff
// until Stop is called.
func (f *Forwarder) run() {
	defer close(f.doneCh)
	state := forwardRunState{backoff: forwardInitialBackoff}
	for f.ctx.Err() == nil {
		if !f.runSession(&state) {
			return
		}
	}
}

// runSession makes one connection attempt and serves it until the connection
// fails or the forwarder stops.  It returns false when the forwarder stopped.
func (f *Forwarder) runSession(state *forwardRunState) bool {
	conn, err := f.connect()
	if err != nil {
		f.noteUnavailable(state, err)
		delay := state.backoff
		state.backoff = nextForwardBackoff(state.backoff)
		return f.waitOrStop(delay)
	}
	state.backoff = forwardInitialBackoff
	f.noteRestored(state)
	state.pending = f.serve(conn, state.pending)
	if closeErr := closeConn(conn); closeErr != nil {
		f.report(forwardStatus("syslog receiver connection closed with an error", closeErr))
	}
	return f.ctx.Err() == nil
}

// noteUnavailable reports the first failed connection until one succeeds.
func (f *Forwarder) noteUnavailable(state *forwardRunState, err error) {
	if state.failureReported {
		return
	}
	state.failureReported = true
	f.report(forwardStatus("syslog receiver unavailable", err))
}

// noteRestored reports a recovered receiver after a reported failure.
func (f *Forwarder) noteRestored(state *forwardRunState) {
	if !state.failureReported {
		return
	}
	state.failureReported = false
	f.report(Entry{
		Actor:          "aegis-system",
		OperationClass: "audit_forward",
		Decision:       "SYSTEM",
		Reason:         "syslog receiver connection restored",
	})
}

// nextForwardBackoff doubles the wait up to the bound.
func nextForwardBackoff(current time.Duration) time.Duration {
	next := current * 2
	if next > forwardMaxBackoff {
		return forwardMaxBackoff
	}
	return next
}

// waitOrStop waits for delay or until the forwarder stops.
func (f *Forwarder) waitOrStop(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// forwardStatus builds a local-only status entry with a one-line error text.
func forwardStatus(prefix string, err error) Entry {
	return Entry{
		Actor:          "aegis-system",
		OperationClass: "audit_forward",
		Decision:       "SYSTEM",
		Reason:         prefix + ": " + NormalizeCommand(err.Error()),
	}
}

// connect opens the receiver connection with a bounded dial and handshake.
func (f *Forwarder) connect() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(f.ctx, forwardConnectTimeout)
	defer cancel()
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", f.addr)
	if err != nil {
		return nil, err
	}
	if f.tlsConfig == nil {
		return raw, nil
	}
	conn := tls.Client(raw, f.tlsConfig)
	if err := conn.HandshakeContext(ctx); err != nil {
		if closeErr := closeConn(raw); closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
		return nil, err
	}
	return conn, nil
}

// closeConn closes a connection and returns any error other than the
// connection already being closed.
func closeConn(conn net.Conn) error {
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// serve writes queued frames to conn until a write fails or the forwarder
// stops.  It returns a frame that must be retried after reconnecting.
func (f *Forwarder) serve(conn net.Conn, pending []byte) []byte {
	if !f.sendLossReport(conn) {
		return pending
	}
	if len(pending) > 0 && f.writeFrame(conn, pending) != nil {
		return pending
	}
	return f.serveLoop(conn)
}

// serveLoop sends queued frames and loss reports until the connection fails
// or the forwarder stops.  It returns a frame that must be retried.
func (f *Forwarder) serveLoop(conn net.Conn) []byte {
	ticker := time.NewTicker(forwardLossReportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return nil
		case <-ticker.C:
			if !f.sendLossReport(conn) {
				return nil
			}
		case frame := <-f.queue:
			if err := f.writeFrame(conn, frame); err != nil {
				return frame
			}
			if !f.sendLossReport(conn) {
				return nil
			}
		}
	}
}

// writeFrame writes one complete framing unit before the write deadline.
func (f *Forwarder) writeFrame(conn net.Conn, frame []byte) error {
	if err := conn.SetWriteDeadline(time.Now().Add(forwardWriteTimeout)); err != nil {
		return err
	}
	for len(frame) > 0 {
		written, err := conn.Write(frame)
		if err != nil {
			return err
		}
		if written == 0 {
			return errors.New("syslog receiver accepted no bytes")
		}
		frame = frame[written:]
	}
	return nil
}

// sendLossReport tells a connected receiver how many records were not sent
// since the last report.  On failure the count is put back for the next
// connection.
func (f *Forwarder) sendLossReport(conn net.Conn) bool {
	count := f.dropped.Swap(0)
	if count == 0 {
		return true
	}
	frame, err := f.lossFrame(count, time.Now().UTC())
	if err != nil {
		f.dropped.Add(count)
		return false
	}
	if err := f.writeFrame(conn, frame); err != nil {
		f.dropped.Add(count)
		return false
	}
	return true
}

// lossFrame builds a syslog frame carrying one JSON record with the number of
// audit records that were not sent to the receiver.
func (f *Forwarder) lossFrame(count uint64, at time.Time) ([]byte, error) {
	entry := Entry{
		Timestamp:      at.Format(time.RFC3339Nano),
		Actor:          "aegis-system",
		OperationClass: "audit_forward_loss",
		Decision:       "SYSTEM",
		Reason:         fmt.Sprintf("%d audit records were not sent to the syslog receiver", count),
	}
	record, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	message := syslogMessage(f.fields, at, entry.Decision, record)
	return octetCountFrame(message), nil
}
