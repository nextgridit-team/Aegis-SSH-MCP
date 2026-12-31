package config

import (
	"os"
	"strings"
	"testing"
)

func TestLoadHostConfigRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "redaction_pattern": ["password=\\S+"]
}`)

	_, err := LoadHostConfig(path)
	if err == nil {
		t.Fatal("expected a config with an unknown field to be refused")
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadHostConfigRejectsInvalidRedactionPattern(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "redaction_enabled": true,
  "redaction_patterns": ["(password=\\S+"]
}`)

	_, err := LoadHostConfig(path)
	if err == nil {
		t.Fatal("expected an invalid redaction pattern to be refused at load")
	}
	if !strings.Contains(err.Error(), "invalid redaction pattern") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadHostConfigAcceptsValidRedactionPatterns(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "redaction_enabled": true,
  "redaction_patterns": ["password=\\S+"]
}`)

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}
	if len(cfg.RedactionPatterns) != 1 {
		t.Fatalf("expected one redaction pattern, got %v", cfg.RedactionPatterns)
	}
}

func TestScanConfigDirFailsOnInvalidRedactionPattern(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "redaction_enabled": true,
  "redaction_patterns": ["password=\\S+"]
}`)
	if _, err := ScanConfigDir(dir); err != nil {
		t.Fatalf("initial scan: %v", err)
	}

	if err := os.WriteFile(path, []byte(`{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "redaction_enabled": true,
  "redaction_patterns": ["(password=\\S+"]
}`), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}

	cfgs, err := ScanConfigDir(dir)
	if err == nil {
		t.Fatalf("expected the scan to fail, got %d loaded hosts", len(cfgs))
	}
	if !strings.Contains(err.Error(), "invalid redaction pattern") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestScanConfigDirFailsOnUnknownField(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "redaction_pattern": ["x"]
}`)

	cfgs, err := ScanConfigDir(dir)
	if err == nil {
		t.Fatalf("expected the scan to fail, got %d loaded hosts", len(cfgs))
	}
	if !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unexpected error: %v", err)
	}
}
