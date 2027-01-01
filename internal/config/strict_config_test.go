package config

import (
	"errors"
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

func TestLoadHostConfigRejectsRedactionEnabledWithoutPatterns(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		fields string
	}{
		{
			name:   "empty pattern list",
			fields: `"redaction_enabled": true, "redaction_patterns": []`,
		},
		{
			name:   "missing pattern list",
			fields: `"redaction_enabled": true`,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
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
  `+tc.fields+`
}`)

			_, err := LoadHostConfig(path)
			if err == nil {
				t.Fatal("expected redaction enabled without patterns to be refused at load")
			}
			var loadErr *LoadError
			if !errors.As(err, &loadErr) {
				t.Fatalf("expected a load error, got %T: %v", err, err)
			}
			if !strings.Contains(err.Error(), "redaction_patterns") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestLoadHostConfigAcceptsRedactionDisabledWithEmptyPatterns(t *testing.T) {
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
  "redaction_enabled": false,
  "redaction_patterns": []
}`)

	if _, err := LoadHostConfig(path); err != nil {
		t.Fatalf("redaction disabled with an empty pattern list should load: %v", err)
	}
}

func TestScanConfigDirFailsOnRedactionEnabledWithoutPatterns(t *testing.T) {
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
  "redaction_patterns": []
}`), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}

	cfgs, err := ScanConfigDir(dir)
	if err == nil {
		t.Fatalf("expected the scan to fail, got %d loaded hosts", len(cfgs))
	}
	if !strings.Contains(err.Error(), "redaction_patterns") {
		t.Fatalf("unexpected error: %v", err)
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

func TestLoadHostConfigRejectsRepeatedFields(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
		key  string
	}{
		{
			name: "duplicated redaction patterns",
			body: `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "` + testFingerprint + `",
  "redaction_enabled": true,
  "redaction_patterns": ["password=\\S+"],
  "redaction_patterns": []
}`,
			key: "redaction_patterns",
		},
		{
			name: "field repeated with different case",
			body: `{
  "alias": "test-host",
  "Alias": "other-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "` + testFingerprint + `"
}`,
			key: "Alias",
		},
		{
			name: "host repeated inside pinned_hosts",
			body: `{
  "config_type": "dynamic",
  "alias": "linux-dynamic",
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/ops.pem",
  "rule_profile": "readonly-safe",
  "pinned_hosts": {
    "host.example.com": "` + testFingerprint + `",
    "host.example.com": "` + otherTestFingerprint + `"
  }
}`,
			key: "host.example.com",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			path := writeConfig(t, dir, "host.json", tc.body)

			_, err := LoadHostConfig(path)
			if err == nil {
				t.Fatal("expected a config that repeats a field name to be refused at load")
			}
			var loadErr *LoadError
			if !errors.As(err, &loadErr) {
				t.Fatalf("expected a load error, got %T: %v", err, err)
			}
			if !strings.Contains(err.Error(), "duplicate object key") {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("expected error to name the repeated key, got %v", err)
			}
		})
	}
}

func TestScanConfigDirFailsOnRepeatedField(t *testing.T) {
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
  "redaction_enabled": true,
  "redaction_patterns": ["password=\\S+"],
  "redaction_patterns": []
}`)

	cfgs, err := ScanConfigDir(dir)
	if err == nil {
		t.Fatalf("expected the scan to fail, got %d loaded hosts", len(cfgs))
	}
	if !strings.Contains(err.Error(), "duplicate object key") {
		t.Fatalf("unexpected error: %v", err)
	}
}
