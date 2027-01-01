package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aegis-ssh-mcp/internal/audit"
	"aegis-ssh-mcp/internal/config"
)

type lockedAuditBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedAuditBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedAuditBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type plainAuditReceiver struct {
	listener net.Listener
	addr     string
	msgs     chan []byte
}

func startPlainAuditReceiver(t *testing.T) *plainAuditReceiver {
	t.Helper()
	var listenerConfig net.ListenConfig
	ln, err := listenerConfig.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen audit receiver: %v", err)
	}
	receiver := &plainAuditReceiver{
		listener: ln,
		addr:     ln.Addr().String(),
		msgs:     make(chan []byte, 8),
	}
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go receiver.serve(conn)
		}
	}()
	t.Cleanup(func() {
		if err := ln.Close(); err != nil {
			t.Errorf("close audit receiver: %v", err)
		}
	})
	return receiver
}

func (r *plainAuditReceiver) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString(' ')
		if err != nil {
			return
		}
		length, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || length <= 0 || length > 1<<20 {
			return
		}
		frame := make([]byte, length)
		if _, err := io.ReadFull(reader, frame); err != nil {
			return
		}
		r.msgs <- frame
	}
}

func TestAuditForwardCopyCarriesSameRedactedRecord(t *testing.T) {
	receiver := startPlainAuditReceiver(t)
	local := &lockedAuditBuffer{}
	logger := audit.NewWithWriter(local)
	forwarder, err := audit.NewForwarder(audit.ForwardConfig{
		Addr:     receiver.addr,
		PlainTCP: true,
	})
	if err != nil {
		t.Fatalf("new forwarder: %v", err)
	}
	logger.AttachForwarder(forwarder)
	t.Cleanup(forwarder.Stop)

	const syntheticSecret = "synthetic-secret-91af"
	cfg := &config.HostConfig{
		LogCommands:       true,
		RedactionEnabled:  true,
		RedactionPatterns: []string{`(?i)token[=:\s]+\S+`},
	}
	logger.Log(audit.Entry{
		CorrelationID:  newAuditTestID(t),
		Actor:          "local-stdio",
		ConfiguredHost: "example-host",
		OperationClass: "unclassified",
		Decision:       "PASS",
		Command:        loggedCommand("curl https://api.example.com/?token="+syntheticSecret, cfg),
		AgentReason:    sanitizedAgentReason("check token="+syntheticSecret, cfg),
	})

	var message []byte
	select {
	case message = <-receiver.msgs:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the forwarded audit record")
	}
	parts := bytes.SplitN(message, []byte(" "), 8)
	if len(parts) != 8 {
		t.Fatalf("unexpected RFC 5424 message: %q", message)
	}
	forwarded := string(parts[7])
	localLine := strings.TrimRight(local.String(), "\n")
	if forwarded != localLine {
		t.Fatalf("forwarded record differs from local record:\nforwarded: %s\nlocal:     %s", forwarded, localLine)
	}
	if strings.Contains(localLine, syntheticSecret) {
		t.Fatalf("record leaks the synthetic secret: %s", localLine)
	}
	if !strings.Contains(localLine, "[REDACTED]") {
		t.Fatalf("record does not show the redaction marker: %s", localLine)
	}
	var decoded audit.Entry
	if err := json.Unmarshal([]byte(forwarded), &decoded); err != nil {
		t.Fatalf("decode forwarded record: %v", err)
	}
	if strings.Contains(decoded.Command, syntheticSecret) || strings.Contains(decoded.AgentReason, syntheticSecret) {
		t.Fatalf("decoded record leaks the synthetic secret: %+v", decoded)
	}
}

func newAuditTestID(t *testing.T) string {
	t.Helper()
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatalf("generate correlation id: %v", err)
	}
	return hex.EncodeToString(buf[:])
}
