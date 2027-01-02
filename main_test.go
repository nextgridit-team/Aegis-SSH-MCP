package main

import (
	"bytes"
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

func TestRunCheckCommandUsesResolvedDirectories(t *testing.T) {
	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	for _, dir := range []string{configsDir, rulesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	profile := `{"profile_name":"tight","executable_whitelist_regex":["^whoami$"]}`
	if err := os.WriteFile(filepath.Join(rulesDir, "tight.json"), []byte(profile), 0o600); err != nil {
		t.Fatalf("write rule file: %v", err)
	}
	t.Setenv("AEGIS_CONFIGS_DIR", configsDir)
	t.Setenv("AEGIS_RULES_DIR", rulesDir)
	t.Setenv("AEGIS_AUDIT_SYSLOG_ADDR", "")
	t.Setenv("AEGIS_AUDIT_SYSLOG_PLAIN", "")
	t.Setenv("AEGIS_AUDIT_SYSLOG_CA_FILE", "")

	var stdout, stderr bytes.Buffer
	if code := runCheckCommand([]string{"--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("check exit code = %d, want 0; stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"ok": true`) || !strings.Contains(stdout.String(), `"rule_profiles": []`) {
		t.Fatalf("unexpected JSON output: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runCheckCommand([]string{"--bogus"}, &stdout, &stderr); code != 2 {
		t.Fatalf("bad option exit code = %d, want 2", code)
	}
}

func TestRunFirstStartIsOffByDefault(t *testing.T) {
	t.Setenv("AEGIS_SETUP", "")
	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	if err := runFirstStart(configsDir, rulesDir); err != nil {
		t.Fatalf("runFirstStart: %v", err)
	}
	if _, err := os.Stat(configsDir); !os.IsNotExist(err) {
		t.Fatalf("setup ran without AEGIS_SETUP: %v", err)
	}
}

func TestRunFirstStartRejectsInvalidSetupBool(t *testing.T) {
	t.Setenv("AEGIS_SETUP", "sometimes")
	if err := runFirstStart(t.TempDir(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "AEGIS_SETUP") {
		t.Fatalf("runFirstStart error = %v, want invalid AEGIS_SETUP error", err)
	}
}

func TestRunFirstStartCreatesFirstHostFromEnvironment(t *testing.T) {
	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	profile := filepath.Join(rulesDir, "readonly-safe.json")
	if err := os.WriteFile(profile, []byte(`{"profile_name":"readonly-safe"}`), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	keysDir := filepath.Join(root, "keys")
	certFile := filepath.Join(root, "certs", "tls.crt")
	keyFile := filepath.Join(root, "certs", "tls.key")
	settings := map[string]string{
		"AEGIS_SETUP":                  "true",
		"AEGIS_SETUP_HOST_NAME":        "web-01",
		"AEGIS_SETUP_HOST_ADDRESS":     "192.0.2.10",
		"AEGIS_SETUP_SSH_PORT":         "22",
		"AEGIS_SETUP_SSH_USER":         "ops",
		"AEGIS_SETUP_HOST_FINGERPRINT": "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
		"AEGIS_SETUP_PROFILE":          "readonly-safe",
		"AEGIS_KEYS_DIR":               keysDir,
		"AEGIS_SSE_BASE_URL":           "https://192.0.2.10:8443",
		"AEGIS_SSE_TLS_CERT_FILE":      certFile,
		"AEGIS_SSE_TLS_KEY_FILE":       keyFile,
		"AEGIS_SSE_DISABLE_TLS":        "false",
	}
	for key, value := range settings {
		t.Setenv(key, value)
	}
	if err := runFirstStart(configsDir, rulesDir); err != nil {
		t.Fatalf("runFirstStart: %v", err)
	}
	if _, err := os.Stat(filepath.Join(configsDir, "web-01.json")); err != nil {
		t.Fatalf("host config was not created: %v", err)
	}
	if _, err := os.Stat(certFile); err != nil {
		t.Fatalf("TLS certificate was not created: %v", err)
	}
}
