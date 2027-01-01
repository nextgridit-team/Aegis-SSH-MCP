package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/audit"
	aegismcp "aegis-ssh-mcp/internal/mcp"
)

func newMinimalServer(t *testing.T) *aegismcp.AegisServer {
	t.Helper()

	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	for _, dir := range []string{configsDir, rulesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	server, err := aegismcp.NewAegisServer(configsDir, rulesDir, audit.NewWithWriter(io.Discard))
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	t.Cleanup(server.Stop)
	return server
}

func TestStartServerRejectsSSEDisableTLSWithoutBoolean(t *testing.T) {
	t.Setenv("AEGIS_SSE_DISABLE_TLS", "sometimes")
	server := newMinimalServer(t)

	err := startServer(server, "sse")
	if err == nil {
		t.Fatal("expected invalid boolean error")
	}
	if !strings.Contains(err.Error(), "invalid boolean value for AEGIS_SSE_DISABLE_TLS") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStartServerRejectsUnsupportedTransport(t *testing.T) {
	server := newMinimalServer(t)

	err := startServer(server, "gopher")
	if err == nil {
		t.Fatal("expected unsupported transport error")
	}
	if !strings.Contains(err.Error(), `unsupported AEGIS_TRANSPORT "gopher"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStartServerValidatesSSEBaseURL(t *testing.T) {
	t.Setenv("AEGIS_SSE_DISABLE_TLS", "true")
	t.Setenv("AEGIS_SSE_BASE_URL", "")
	server := newMinimalServer(t)

	err := startServer(server, "sse")
	if err == nil {
		t.Fatal("expected missing base URL error")
	}
	if !strings.Contains(err.Error(), "AEGIS_SSE_BASE_URL is required for SSE transport") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestResolveDirPrefersEnvironment(t *testing.T) {
	t.Setenv("AEGIS_CONFIGS_DIR", "/env/configs")
	if got := resolveDir("AEGIS_CONFIGS_DIR", "configs", "/configs"); got != "/env/configs" {
		t.Fatalf("resolveDir = %q, want environment value", got)
	}
}

func TestAllowedOriginsFromEnv(t *testing.T) {
	t.Setenv("AEGIS_SSE_ALLOWED_ORIGINS", "")
	if got := allowedOriginsFromEnv(); got != nil {
		t.Fatalf("empty setting produced %v", got)
	}

	t.Setenv("AEGIS_SSE_ALLOWED_ORIGINS", "https://one.example, https://two.example")
	got := allowedOriginsFromEnv()
	if len(got) != 2 || got[0] != "https://one.example" || got[1] != "https://two.example" {
		t.Fatalf("parsed origins = %v", got)
	}

	t.Setenv("AEGIS_SSE_ALLOWED_ORIGINS", "https://one.example,")
	got = allowedOriginsFromEnv()
	if len(got) != 2 || got[1] != "" {
		t.Fatalf("empty entry was not preserved for validation: %v", got)
	}
}

func TestNewAuditLoggerKeepsForwardingOffByDefault(t *testing.T) {
	t.Setenv("AEGIS_AUDIT_SYSLOG_ADDR", "")
	t.Setenv("AEGIS_AUDIT_SYSLOG_PLAIN", "")
	t.Setenv("AEGIS_AUDIT_SYSLOG_CA_FILE", "")

	logger, err := newAuditLogger()
	if err != nil {
		t.Fatalf("default audit logger failed: %v", err)
	}
	if logger == nil {
		t.Fatal("expected a logger")
	}
}

func TestNewAuditLoggerRejectsInvalidForwardingSettings(t *testing.T) {
	t.Setenv("AEGIS_AUDIT_SYSLOG_ADDR", "receiver.example.com:6514")
	t.Setenv("AEGIS_AUDIT_SYSLOG_PLAIN", "sometimes")
	t.Setenv("AEGIS_AUDIT_SYSLOG_CA_FILE", "")

	if _, err := newAuditLogger(); err == nil {
		t.Fatal("expected an invalid boolean setting error")
	}
}
