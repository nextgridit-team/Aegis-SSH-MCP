package audit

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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const testWait = 5 * time.Second

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) lines() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	text := strings.TrimRight(b.buf.String(), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

type receiverCert struct {
	cert   tls.Certificate
	pem    []byte
	pool   *x509.CertPool
	caFile string
	serial *big.Int
}

func newReceiverCert(t *testing.T, dnsNames []string, ips []net.IP) receiverCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate receiver key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Aegis Audit Receiver Test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create receiver certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal receiver key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load receiver key pair: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse receiver certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	caFile := filepath.Join(t.TempDir(), "receiver-ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write receiver CA file: %v", err)
	}
	return receiverCert{cert: tlsCert, pem: certPEM, pool: pool, caFile: caFile, serial: serial}
}

func loopbackCert(t *testing.T) receiverCert {
	t.Helper()
	return newReceiverCert(t, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
}

type syslogReceiver struct {
	listener net.Listener
	addr     string
	msgs     chan []byte
	done     chan struct{}
	closeOne sync.Once
	mu       sync.Mutex
	conns    []net.Conn
	wg       sync.WaitGroup
}

func startSyslogReceiver(t *testing.T, ln net.Listener) *syslogReceiver {
	t.Helper()
	r := &syslogReceiver{
		listener: ln,
		addr:     ln.Addr().String(),
		msgs:     make(chan []byte, 4096),
		done:     make(chan struct{}),
	}
	r.wg.Add(1)
	go r.acceptLoop()
	t.Cleanup(func() { r.close(t) })
	return r
}

func startTLSSyslogReceiver(t *testing.T, cert tls.Certificate) *syslogReceiver {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen TLS receiver: %v", err)
	}
	return startSyslogReceiver(t, ln)
}

func listenLocalTCP(t *testing.T) net.Listener {
	t.Helper()
	var listenerConfig net.ListenConfig
	ln, err := listenerConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	return ln
}

func startPlainSyslogReceiver(t *testing.T) *syslogReceiver {
	t.Helper()
	return startSyslogReceiver(t, listenLocalTCP(t))
}

func (r *syslogReceiver) acceptLoop() {
	defer r.wg.Done()
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			return
		}
		r.mu.Lock()
		r.conns = append(r.conns, conn)
		r.mu.Unlock()
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			defer conn.Close()
			r.readFrames(conn)
		}()
	}
}

func (r *syslogReceiver) readFrames(conn net.Conn) {
	reader := bufio.NewReader(conn)
	for {
		msg, err := readOctetFrame(reader)
		if err != nil {
			return
		}
		select {
		case r.msgs <- msg:
		case <-r.done:
			return
		}
	}
}

func (r *syslogReceiver) close(t *testing.T) {
	t.Helper()
	r.closeOne.Do(func() {
		close(r.done)
		if err := r.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close receiver listener: %v", err)
		}
		r.mu.Lock()
		for _, conn := range r.conns {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("close receiver connection: %v", err)
			}
		}
		r.mu.Unlock()
		r.wg.Wait()
	})
}

func (r *syslogReceiver) nextMessage(t *testing.T, timeout time.Duration) []byte {
	t.Helper()
	select {
	case msg := <-r.msgs:
		return msg
	case <-time.After(timeout):
		t.Fatal("timed out waiting for a syslog message")
		return nil
	}
}

func readOctetFrame(reader *bufio.Reader) ([]byte, error) {
	lengthToken, err := reader.ReadString(' ')
	if err != nil {
		return nil, err
	}
	length, err := strconv.Atoi(strings.TrimSpace(lengthToken))
	if err != nil || length <= 0 || length > 1<<20 {
		return nil, fmt.Errorf("invalid octet-count length %q", lengthToken)
	}
	frame := make([]byte, length)
	if _, err := io.ReadFull(reader, frame); err != nil {
		return nil, err
	}
	return frame, nil
}

func syslogBody(t *testing.T, message []byte) []byte {
	t.Helper()
	parts := bytes.SplitN(message, []byte(" "), 8)
	if len(parts) != 8 || string(parts[6]) != "-" {
		t.Fatalf("unexpected RFC 5424 message: %q", message)
	}
	return parts[7]
}

func waitForCondition(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(testWait)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func closedLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln := listenLocalTCP(t)
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release loopback port: %v", err)
	}
	return addr
}

func forwardedLogger(t *testing.T, cfg ForwardConfig) (*Logger, *lockedBuffer, *Forwarder) {
	t.Helper()
	buf := &lockedBuffer{}
	logger := NewWithWriter(buf)
	forwarder, err := NewForwarder(cfg)
	if err != nil {
		t.Fatalf("new forwarder: %v", err)
	}
	logger.AttachForwarder(forwarder)
	t.Cleanup(forwarder.Stop)
	return logger, buf, forwarder
}

func TestLoadForwardConfigDefaultsAndValidation(t *testing.T) {
	cfg, err := LoadForwardConfig(func(string) string { return "" })
	if err != nil {
		t.Fatalf("default config must load: %v", err)
	}
	if cfg.Addr != "" || cfg.PlainTCP || cfg.CAFile != "" {
		t.Fatalf("default config must disable forwarding: %+v", cfg)
	}

	values := map[string]string{
		"AEGIS_AUDIT_SYSLOG_ADDR":    "logreceiver.example.com:6514",
		"AEGIS_AUDIT_SYSLOG_CA_FILE": "/certs/receiver-ca.pem",
	}
	cfg, err = LoadForwardConfig(func(key string) string { return values[key] })
	if err != nil {
		t.Fatalf("valid TLS config rejected: %v", err)
	}
	if cfg.PlainTCP || cfg.Addr != values["AEGIS_AUDIT_SYSLOG_ADDR"] {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	plain := map[string]string{
		"AEGIS_AUDIT_SYSLOG_ADDR":  "127.0.0.1:514",
		"AEGIS_AUDIT_SYSLOG_PLAIN": "true",
	}
	if _, err := LoadForwardConfig(func(key string) string { return plain[key] }); err != nil {
		t.Fatalf("loopback plaintext config rejected: %v", err)
	}
	for _, addr := range []string{"[::1]:514", "localhost:514"} {
		plain["AEGIS_AUDIT_SYSLOG_ADDR"] = addr
		if _, err := LoadForwardConfig(func(key string) string { return plain[key] }); err != nil {
			t.Fatalf("loopback plaintext %q rejected: %v", addr, err)
		}
	}

	plain["AEGIS_AUDIT_SYSLOG_ADDR"] = "192.0.2.10:514"
	if _, err := LoadForwardConfig(func(key string) string { return plain[key] }); err == nil {
		t.Fatal("plaintext syslog to a non-loopback receiver must be refused")
	}

	bad := []map[string]string{
		{"AEGIS_AUDIT_SYSLOG_ADDR": "missing-port"},
		{"AEGIS_AUDIT_SYSLOG_ADDR": "192.0.2.10:99999"},
		{"AEGIS_AUDIT_SYSLOG_ADDR": "192.0.2.10:0"},
		{"AEGIS_AUDIT_SYSLOG_ADDR": "host with space:6514"},
		{"AEGIS_AUDIT_SYSLOG_ADDR": "receiver.example.com:6514", "AEGIS_AUDIT_SYSLOG_PLAIN": "sometimes"},
		{"AEGIS_AUDIT_SYSLOG_PLAIN": "true"},
		{"AEGIS_AUDIT_SYSLOG_CA_FILE": "/certs/receiver-ca.pem"},
	}
	for _, env := range bad {
		if _, err := LoadForwardConfig(func(key string) string { return env[key] }); err == nil {
			t.Fatalf("invalid environment accepted: %v", env)
		}
	}
}

func TestLoadForwardConfigDoesNotEchoReceiverSecrets(t *testing.T) {
	const secret = "synthetic-receiver-secret-7f3a"
	values := map[string]string{
		"AEGIS_AUDIT_SYSLOG_ADDR": "receiveruser:" + secret + "@192.0.2.10:6514",
	}
	_, err := LoadForwardConfig(func(key string) string { return values[key] })
	if err == nil {
		t.Fatal("expected an address validation error")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "receiveruser") {
		t.Fatalf("error text leaked the address user information: %v", err)
	}
}

func TestNewForwarderDoesNotEchoCAFileContentOrPath(t *testing.T) {
	const secret = "synthetic-ca-secret-51bc"
	path := filepath.Join(t.TempDir(), secret+".pem")
	if err := os.WriteFile(path, []byte(secret+" not a pem certificate"), 0o600); err != nil {
		t.Fatalf("write bad CA file: %v", err)
	}
	_, err := NewForwarder(ForwardConfig{Addr: "192.0.2.10:6514", CAFile: path})
	if err == nil {
		t.Fatal("expected an invalid CA file error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error text leaked the CA file path or content: %v", err)
	}
	missing := filepath.Join(t.TempDir(), secret+"-missing.pem")
	_, err = NewForwarder(ForwardConfig{Addr: "192.0.2.10:6514", CAFile: missing})
	if err == nil {
		t.Fatal("expected a missing CA file error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error text leaked the missing CA file path: %v", err)
	}
}

func TestForwarderDeliversSameRecordOverTLSAfterLocalWrite(t *testing.T) {
	cert := loopbackCert(t)
	receiver := startTLSSyslogReceiver(t, cert.cert)
	logger, local, forwarder := forwardedLogger(t, ForwardConfig{
		Addr:   receiver.addr,
		CAFile: cert.caFile,
	})
	if forwarder.tlsConfig == nil || forwarder.tlsConfig.InsecureSkipVerify {
		t.Fatal("receiver certificate verification must always be enabled")
	}

	entry := Entry{
		CorrelationID:  "0123456789abcdef0123456789abcdef",
		Actor:          "local-stdio",
		ConfiguredHost: "example-host",
		OperationClass: "uptime",
		Decision:       "PASS",
		DurationMs:     4,
	}
	logger.Log(entry)

	message := receiver.nextMessage(t, testWait)
	body := syslogBody(t, message)
	localLines := local.lines()
	if len(localLines) != 1 {
		t.Fatalf("expected one local line, got %d: %v", len(localLines), localLines)
	}
	if string(body) != localLines[0] {
		t.Fatalf("forwarded record differs from local record:\nforwarded: %s\nlocal:     %s", body, localLines[0])
	}
	if !bytes.HasPrefix(message, []byte("<110>1 ")) {
		t.Fatalf("unexpected syslog header: %q", message)
	}
	if !bytes.Contains(message, []byte(" aegis-ssh-mcp ")) || !bytes.Contains(message, []byte(" audit - ")) {
		t.Fatalf("syslog header is missing app or msgid: %q", message)
	}
	var decoded Entry
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("forwarded record is not valid JSON: %v", err)
	}
	if decoded.CorrelationID != entry.CorrelationID || decoded.Decision != entry.Decision {
		t.Fatalf("unexpected forwarded entry: %+v", decoded)
	}
}

func TestForwarderRefusesUntrustedAndWrongHostCertificates(t *testing.T) {
	trusted := loopbackCert(t)
	untrusted := loopbackCert(t)
	wrongName := newReceiverCert(t, []string{"receiver.example.com"}, []net.IP{net.ParseIP("192.0.2.20")})

	cases := []struct {
		name   string
		cert   tls.Certificate
		caFile string
	}{
		{name: "untrusted certificate", cert: untrusted.cert, caFile: trusted.caFile},
		{name: "wrong host name", cert: wrongName.cert, caFile: wrongName.caFile},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			receiver := startTLSSyslogReceiver(t, tc.cert)
			logger, local, _ := forwardedLogger(t, ForwardConfig{
				Addr:   receiver.addr,
				CAFile: tc.caFile,
			})
			logger.Log(Entry{Actor: "local-stdio", ConfiguredHost: "example-host", OperationClass: "uptime", Decision: "PASS"})
			waitForCondition(t, "local unavailable status", func() bool {
				return localHasOperationClass(local, "audit_forward")
			})
			select {
			case msg := <-receiver.msgs:
				t.Fatalf("receiver with %s received a record: %q", tc.name, msg)
			case <-time.After(300 * time.Millisecond):
			}
			if countOperationClass(local, "uptime") != 1 {
				t.Fatal("local audit record must still be written when the receiver is rejected")
			}
		})
	}
}

func localHasOperationClass(buf *lockedBuffer, class string) bool {
	return countOperationClass(buf, class) > 0
}

func countOperationClass(buf *lockedBuffer, class string) int {
	count := 0
	for _, line := range buf.lines() {
		var entry Entry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		if entry.OperationClass == class {
			count++
		}
	}
	return count
}

func TestForwarderSlowReceiverDoesNotBlockLocalLogging(t *testing.T) {
	ln := listenLocalTCP(t)
	stalled := &stalledReceiver{listener: ln}
	t.Cleanup(func() { stalled.close(t) })
	go stalled.accept()

	logger, local, forwarder := forwardedLogger(t, ForwardConfig{Addr: ln.Addr().String()})
	start := time.Now()
	for i := 0; i < 12; i++ {
		logger.Log(Entry{
			CorrelationID:  fmt.Sprintf("slow-%02d", i),
			Actor:          "local-stdio",
			ConfiguredHost: "example-host",
			OperationClass: "uptime",
			Decision:       "PASS",
		})
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Log blocked for %s on a stalled receiver", elapsed)
	}
	if countOperationClass(local, "uptime") != 12 {
		t.Fatalf("local log is missing records: %d lines", len(local.lines()))
	}
	if queued := len(forwarder.queue); queued > forwardQueueSize {
		t.Fatalf("forwarding queue grew past its bound: %d", queued)
	}
	stopStart := time.Now()
	forwarder.Stop()
	if elapsed := time.Since(stopStart); elapsed > 2*time.Second {
		t.Fatalf("Stop waited %s for a stalled handshake", elapsed)
	}
}

type stalledReceiver struct {
	listener net.Listener
	mu       sync.Mutex
	conns    []net.Conn
}

type silentTLSReceiver struct {
	listener net.Listener
	addr     string
	closeOne sync.Once
	mu       sync.Mutex
	conns    []net.Conn
}

func startSilentTLSReceiver(t *testing.T, cert tls.Certificate) *silentTLSReceiver {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen silent TLS receiver: %v", err)
	}
	receiver := &silentTLSReceiver{
		listener: ln,
		addr:     ln.Addr().String(),
	}
	go receiver.acceptLoop()
	t.Cleanup(func() { receiver.close(t) })
	return receiver
}

func (s *silentTLSReceiver) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		if tlsConn, ok := conn.(*tls.Conn); ok {
			if tcpConn, tcpOK := tlsConn.NetConn().(*net.TCPConn); tcpOK {
				if err := tcpConn.SetReadBuffer(1024); err != nil {
					_ = conn.Close()
					continue
				}
			}
			if err := tlsConn.HandshakeContext(context.Background()); err != nil {
				_ = conn.Close()
				continue
			}
		}
		s.mu.Lock()
		s.conns = append(s.conns, conn)
		s.mu.Unlock()
	}
}

func (s *silentTLSReceiver) close(t *testing.T) {
	t.Helper()
	s.closeOne.Do(func() {
		if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close silent receiver: %v", err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, conn := range s.conns {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("close silent connection: %v", err)
			}
		}
	})
}

// fullQueueCallLimit bounds one Log call made while the forwarding queue is
// full.  The dropping path returns at once, while a queue offer that waits
// for a free slot stays blocked until a receiver write times out
// (forwardWriteTimeout) or forever when nothing drains the queue.
const fullQueueCallLimit = time.Second

func TestForwarderSlowReaderDropsIntoLimitedQueueWithoutBlocking(t *testing.T) {
	logFullQueueDropsWithoutBlocking(t)

	cert := loopbackCert(t)
	receiver := startSilentTLSReceiver(t, cert.cert)
	logger, local, forwarder := forwardedLogger(t, ForwardConfig{
		Addr:   receiver.addr,
		CAFile: cert.caFile,
	})
	t.Cleanup(func() { receiver.close(t) })
	payload := strings.Repeat("x", 32*1024)
	const total = forwardQueueSize + 200
	for i := 0; i < total; i++ {
		logger.Log(Entry{
			CorrelationID:  fmt.Sprintf("slow-read-%03d", i),
			Actor:          "local-stdio",
			ConfiguredHost: "example-host",
			OperationClass: "uptime",
			Decision:       "PASS",
			Command:        payload,
		})
	}
	waitForCondition(t, "dropped records on a slow receiver", func() bool {
		return forwarder.dropped.Load() > 0
	})
	if countOperationClass(local, "uptime") != total {
		t.Fatal("local log is missing records while the receiver is slow")
	}
	if countOperationClass(local, "audit_forward_drop") == 0 {
		t.Fatal("dropped records were not recorded in the local log")
	}
	if queued := len(forwarder.queue); queued > forwardQueueSize {
		t.Fatalf("forwarding queue grew past its bound: %d", queued)
	}
}

// logFullQueueDropsWithoutBlocking fills the forwarding queue of a stopped
// forwarder and requires the next log call to drop at once.  Nothing drains
// the queue, so a queue offer that waited for a free slot would never return;
// the dropping path returns immediately and records the drop locally.
func logFullQueueDropsWithoutBlocking(t *testing.T) {
	t.Helper()
	logger, local, forwarder := forwardedLogger(t, ForwardConfig{Addr: closedLoopbackAddr(t)})
	forwarder.Stop()
	for i := 0; i < forwardQueueSize; i++ {
		logger.Log(Entry{
			CorrelationID:  fmt.Sprintf("fill-%03d", i),
			Actor:          "local-stdio",
			ConfiguredHost: "example-host",
			OperationClass: "uptime",
			Decision:       "PASS",
		})
	}
	if queued := len(forwarder.queue); queued != forwardQueueSize {
		t.Fatalf("filled forwarding queue holds %d frames, want %d", queued, forwardQueueSize)
	}
	logReturnsWithin(t, logger)
	if got := forwarder.dropped.Load(); got != 1 {
		t.Fatalf("full forwarding queue recorded %d drops, want 1", got)
	}
	if countOperationClass(local, "uptime") != forwardQueueSize+1 {
		t.Fatal("local log is missing records while the forwarding queue is full")
	}
	if countOperationClass(local, "audit_forward_drop") != 1 {
		t.Fatal("the dropped record was not recorded in the local log")
	}
}

// logReturnsWithin logs one record from its own goroutine and fails the test
// when the call has not returned after fullQueueCallLimit.  The goroutine
// keeps a blocking queue offer from hanging the test until the package
// timeout.
func logReturnsWithin(t *testing.T, logger *Logger) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		logger.Log(Entry{
			CorrelationID:  "full-queue-drop",
			Actor:          "local-stdio",
			ConfiguredHost: "example-host",
			OperationClass: "uptime",
			Decision:       "PASS",
		})
	}()
	timer := time.NewTimer(fullQueueCallLimit)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatalf("Log blocked for %s with a full forwarding queue", fullQueueCallLimit)
	}
}

func (s *stalledReceiver) accept() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns = append(s.conns, conn)
		s.mu.Unlock()
	}
}

func (s *stalledReceiver) close(t *testing.T) {
	t.Helper()
	if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Errorf("close stalled listener: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.conns {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close stalled connection: %v", err)
		}
	}
}

func TestForwarderReportsDroppedRecordsToLocalLogAndReceiver(t *testing.T) {
	cert := loopbackCert(t)
	addr := closedLoopbackAddr(t)
	logger, local, _ := forwardedLogger(t, ForwardConfig{
		Addr:   addr,
		CAFile: cert.caFile,
	})

	const total = forwardQueueSize + 30
	for i := 0; i < total; i++ {
		logger.Log(Entry{
			CorrelationID:  fmt.Sprintf("lost-%03d", i),
			Actor:          "local-stdio",
			ConfiguredHost: "example-host",
			OperationClass: "uptime",
			Decision:       "PASS",
		})
	}

	dropped := countOperationClass(local, "audit_forward_drop")
	if dropped == 0 {
		t.Fatal("expected dropped-record records in the local log")
	}
	if got := countOperationClass(local, "uptime"); got != total {
		t.Fatalf("local log must keep every original record: got %d, want %d", got, total)
	}

	ln, err := tls.Listen("tcp", addr, &tls.Config{
		Certificates: []tls.Certificate{cert.cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("receiver did not return on %s: %v", addr, err)
	}
	receiver := startSyslogReceiver(t, ln)

	delivered := 0
	reportedLost := 0
	deadline := time.Now().Add(testWait)
	for delivered+dropped < total || reportedLost < dropped {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: delivered=%d reportedLost=%d dropped=%d total=%d", delivered, reportedLost, dropped, total)
		}
		message := receiver.nextMessage(t, time.Until(deadline))
		var entry Entry
		if err := json.Unmarshal(syslogBody(t, message), &entry); err != nil {
			t.Fatalf("decode forwarded record: %v", err)
		}
		if entry.OperationClass == "audit_forward_loss" {
			reportedLost += parseLostCount(t, entry.Reason)
			continue
		}
		delivered++
	}
	if delivered+dropped != total {
		t.Fatalf("receiver got %d records and %d loss records are counted, total is %d", delivered, dropped, total)
	}
}

func parseLostCount(t *testing.T, reason string) int {
	t.Helper()
	fields := strings.Fields(reason)
	if len(fields) == 0 {
		t.Fatalf("loss reason has no count: %q", reason)
	}
	count, err := strconv.Atoi(fields[0])
	if err != nil {
		t.Fatalf("loss reason does not start with a count: %q", reason)
	}
	return count
}

func TestForwarderControlCharactersCannotCreateSecondRecord(t *testing.T) {
	cert := loopbackCert(t)
	receiver := startTLSSyslogReceiver(t, cert.cert)
	logger, local, _ := forwardedLogger(t, ForwardConfig{
		Addr:   receiver.addr,
		CAFile: cert.caFile,
	})
	logger.Log(Entry{
		CorrelationID:  "control-chars-001",
		Actor:          "local-stdio",
		ConfiguredHost: "example-host",
		OperationClass: "unclassified",
		Decision:       "FAIL",
		Reason:         "line one\nline two\r\nline three\x00\x1b",
		AgentReason:    "reason\n<999>1 forged record\r\n",
	})

	message := receiver.nextMessage(t, testWait)
	if bytes.ContainsAny(message, "\r\n\x00\x1b") {
		t.Fatalf("syslog message carries a raw control character: %q", message)
	}
	body := syslogBody(t, message)
	var decoded Entry
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("forwarded record is not valid JSON: %v", err)
	}
	if !strings.Contains(decoded.Reason, "\n") || !strings.Contains(decoded.AgentReason, "\n") {
		t.Fatalf("expected escaped line breaks in the decoded record: %+v", decoded)
	}
	if len(local.lines()) != 1 {
		t.Fatalf("expected one local line, got %d", len(local.lines()))
	}
	select {
	case extra := <-receiver.msgs:
		t.Fatalf("receiver got a second record: %q", extra)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestForwarderPlainTCPWorksOnlyForLoopbackReceiver(t *testing.T) {
	receiver := startPlainSyslogReceiver(t)
	logger, local, _ := forwardedLogger(t, ForwardConfig{
		Addr:     receiver.addr,
		PlainTCP: true,
	})
	logger.Log(Entry{
		CorrelationID:  "plain-001",
		Actor:          "local-stdio",
		ConfiguredHost: "example-host",
		OperationClass: "uptime",
		Decision:       "PASS",
	})
	message := receiver.nextMessage(t, testWait)
	if string(syslogBody(t, message)) != local.lines()[0] {
		t.Fatal("plaintext forwarded record differs from local record")
	}

	if _, err := NewForwarder(ForwardConfig{Addr: "192.0.2.10:514", PlainTCP: true}); err == nil {
		t.Fatal("NewForwarder accepted plaintext syslog to a non-loopback receiver")
	}
}

func TestSyslogMessageFormatting(t *testing.T) {
	fields := syslogFields{hostname: "aegis-test", procID: "4242"}
	at := time.Date(2027, 1, 2, 3, 4, 5, 123456000, time.UTC)
	cases := map[string]string{
		"PASS":      "<110>1 2027-01-02T03:04:05.123456Z aegis-test aegis-ssh-mcp 4242 audit - ",
		"FAIL":      "<109>1 2027-01-02T03:04:05.123456Z aegis-test aegis-ssh-mcp 4242 audit - ",
		"CANCELLED": "<109>1 2027-01-02T03:04:05.123456Z aegis-test aegis-ssh-mcp 4242 audit - ",
		"ERROR":     "<108>1 2027-01-02T03:04:05.123456Z aegis-test aegis-ssh-mcp 4242 audit - ",
	}
	for decision, want := range cases {
		got := string(syslogMessage(fields, at, decision, []byte(`{"k":"v"}`)))
		if got != want+`{"k":"v"}` {
			t.Fatalf("decision %s: got %q, want prefix %q", decision, got, want)
		}
	}

	frame := octetCountFrame([]byte("hello"))
	if string(frame) != "5 hello" {
		t.Fatalf("unexpected octet-count frame: %q", frame)
	}
	body := sanitizeSyslogBody([]byte("a\nb\rc\x00d\x7f"))
	if strings.ContainsAny(string(body), "\n\r\x00\x7f") {
		t.Fatalf("control characters survived sanitizing: %q", body)
	}
}
