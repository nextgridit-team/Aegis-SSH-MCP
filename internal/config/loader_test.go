package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testFingerprint is a syntactically valid SHA256 fingerprint (32 zero bytes).
var testFingerprint = "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(make([]byte, 32)), "=")

// otherTestFingerprint is a second valid fingerprint distinct from testFingerprint.
var otherTestFingerprint = "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32)), "=")

func writeConfig(t *testing.T, dir, name, body string) string {
	t.Helper()

	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

func TestLoadHostConfigAppliesDefaults(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`"
}`)

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}

	if cfg.SSHPort != 22 {
		t.Fatalf("expected default SSH port 22, got %d", cfg.SSHPort)
	}
	if cfg.TimeoutSeconds != 30 {
		t.Fatalf("expected default timeout 30, got %d", cfg.TimeoutSeconds)
	}
	if cfg.CommandTimeoutSeconds != 30 {
		t.Fatalf("expected default command timeout 30, got %d", cfg.CommandTimeoutSeconds)
	}
	if cfg.ConfigType != ConfigTypeHost {
		t.Fatalf("expected default config type %q, got %q", ConfigTypeHost, cfg.ConfigType)
	}
}

func TestLoadDynamicConfigAllowsMissingHostIP(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "dynamic.json", `{
  "config_type": "dynamic",
  "alias": "linux-readonly",
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/ops.pem",
  "rule_profile": "readonly-safe",
  "pinned_hosts": {
    "192.168.1.42": "`+testFingerprint+`"
  }
}`)

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load dynamic config: %v", err)
	}

	if cfg.ConfigType != ConfigTypeDynamic {
		t.Fatalf("expected dynamic config type, got %q", cfg.ConfigType)
	}
	if cfg.HostIP != "" {
		t.Fatalf("expected dynamic config to keep empty host_ip, got %q", cfg.HostIP)
	}
}

func TestScanConfigDirRejectsDuplicateAliases(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, name := range []string{"one.json", "two.json"} {
		writeConfig(t, dir, name, `{
  "alias": "dup-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`"
}`)
	}

	_, err := ScanConfigDir(dir)
	if err == nil {
		t.Fatal("expected duplicate alias error")
	}
	if !strings.Contains(err.Error(), `duplicate host alias "dup-host"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadHostConfigHonoursCommandTimeout(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "command_timeout_seconds": 12,
  "host_key_fingerprint": "`+testFingerprint+`"
}`)

	cfg, err := LoadHostConfig(path)
	if err != nil {
		t.Fatalf("load host config: %v", err)
	}
	if cfg.CommandTimeoutSeconds != 12 {
		t.Fatalf("expected command timeout 12, got %d", cfg.CommandTimeoutSeconds)
	}
}

func TestValidateRejectsNegativeCommandTimeout(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		Alias:                 "test-host",
		HostIP:                "192.168.1.10",
		SSHUser:               "root",
		AuthMethod:            AuthMethodKey,
		KeyPath:               "/keys/test.pem",
		RuleProfile:           "readonly-safe",
		HostKeyFingerprint:    testFingerprint,
		CommandTimeoutSeconds: -1,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected negative command_timeout_seconds to be rejected")
	} else if !strings.Contains(err.Error(), "command_timeout_seconds") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateNormalizesAPIKeys(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		Alias:              "test-host",
		HostIP:             "192.168.1.10",
		SSHUser:            "root",
		AuthMethod:         AuthMethodKey,
		KeyPath:            "/keys/test.pem",
		RuleProfile:        "readonly-safe",
		HostKeyFingerprint: testFingerprint,
		APIKeys:            []APIKey{{Key: " alpha "}, {Key: ""}, {Key: "beta"}, {Key: "alpha"}},
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate host config: %v", err)
	}

	if len(cfg.APIKeys) != 2 {
		t.Fatalf("expected 2 normalized API keys, got %d", len(cfg.APIKeys))
	}
	if cfg.APIKeys[0].Key != "alpha" || cfg.APIKeys[1].Key != "beta" {
		t.Fatalf("unexpected normalized API keys: %v", cfg.APIKeys)
	}
}

func TestValidateRejectsMissingHostKeyFingerprint(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		Alias:       "test-host",
		HostIP:      "192.168.1.10",
		SSHUser:     "root",
		AuthMethod:  AuthMethodKey,
		KeyPath:     "/keys/test.pem",
		RuleProfile: "readonly-safe",
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected missing host key fingerprint error")
	}
	var identityErr *IdentityError
	if !errors.As(err, &identityErr) {
		t.Fatalf("expected an IdentityError, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "host_key_fingerprint is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateRejectsMalformedHostKeyFingerprint(t *testing.T) {
	t.Parallel()

	for _, fingerprint := range []string{
		"replace-this-with-your-real-host-key",
		"MD5:aa:bb:cc",
		"SHA256:",
		"SHA256:not-base64!!",
		"SHA256:c2hvcnQ=",
	} {
		cfg := &HostConfig{
			Alias:              "test-host",
			HostIP:             "192.168.1.10",
			SSHUser:            "root",
			AuthMethod:         AuthMethodKey,
			KeyPath:            "/keys/test.pem",
			RuleProfile:        "readonly-safe",
			HostKeyFingerprint: fingerprint,
		}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected %q to be rejected", fingerprint)
		}
	}
}

func TestValidateDynamicConfigRequiresPinnedHosts(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		ConfigType:  ConfigTypeDynamic,
		Alias:       "linux-dynamic",
		SSHUser:     "ops",
		AuthMethod:  AuthMethodKey,
		KeyPath:     "/keys/ops.pem",
		RuleProfile: "readonly-safe",
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected missing pinned_hosts error")
	}
	if !strings.Contains(err.Error(), "pinned_hosts is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateDynamicConfigNormalizesPinnedHosts(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		ConfigType:  ConfigTypeDynamic,
		Alias:       "linux-dynamic",
		SSHUser:     "ops",
		AuthMethod:  AuthMethodKey,
		KeyPath:     "/keys/ops.pem",
		RuleProfile: "readonly-safe",
		PinnedHosts: map[string]string{"  WEB-01.Example.COM ": testFingerprint},
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate dynamic config: %v", err)
	}

	fingerprint, err := cfg.FingerprintFor("web-01.example.com")
	if err != nil {
		t.Fatalf("fingerprint for normalized host: %v", err)
	}
	if fingerprint != testFingerprint {
		t.Fatalf("unexpected fingerprint: %q", fingerprint)
	}
}

func TestValidateRejectsFingerprintFieldOnDynamicConfig(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		ConfigType:         ConfigTypeDynamic,
		Alias:              "linux-dynamic",
		SSHUser:            "ops",
		AuthMethod:         AuthMethodKey,
		KeyPath:            "/keys/ops.pem",
		RuleProfile:        "readonly-safe",
		HostKeyFingerprint: testFingerprint,
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected host_key_fingerprint rejection on a dynamic config")
	}
	if !strings.Contains(err.Error(), "use pinned_hosts") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestScanConfigDirFailsOnUnpinnedIdentity(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeConfig(t, dir, "pinned.json", `{
  "alias": "pinned-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`"
}`)
	writeConfig(t, dir, "unpinned.json", `{
  "alias": "unpinned-host",
  "host_ip": "192.168.1.11",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe"
}`)

	cfgs, err := ScanConfigDir(dir)
	if err == nil {
		t.Fatalf("expected the scan to fail, got %d loaded hosts", len(cfgs))
	}
	if !strings.Contains(err.Error(), "host identity is not pinned in unpinned.json") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateDynamicConfigNormalizesIPv6PinnedHosts(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		ConfigType:  ConfigTypeDynamic,
		Alias:       "linux-dynamic",
		SSHUser:     "ops",
		AuthMethod:  AuthMethodKey,
		KeyPath:     "/keys/ops.pem",
		RuleProfile: "readonly-safe",
		PinnedHosts: map[string]string{"[2001:DB8:0:0:0:0:0:10]": testFingerprint},
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate dynamic config: %v", err)
	}

	for _, spelling := range []string{
		"2001:db8::10",
		"[2001:db8::10]",
		"2001:0db8:0000:0000:0000:0000:0000:0010",
	} {
		fingerprint, err := cfg.FingerprintFor(spelling)
		if err != nil {
			t.Fatalf("fingerprint for %q: %v", spelling, err)
		}
		if fingerprint != testFingerprint {
			t.Fatalf("unexpected fingerprint for %q: %q", spelling, fingerprint)
		}
	}
}

func TestFingerprintForRejectsOtherIPv6SpellingOfPinnedHost(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		ConfigType:  ConfigTypeDynamic,
		PinnedHosts: map[string]string{"2001:db8::10": testFingerprint},
	}

	if _, err := cfg.FingerprintFor("2001:db8::11"); err == nil {
		t.Fatal("expected an unpinned IPv6 address to be refused")
	}
	if _, err := cfg.FingerprintFor("[2001:db8::10]"); err != nil {
		t.Fatalf("expected bracketed pinned IPv6 address to resolve: %v", err)
	}
}

func TestValidateDynamicConfigRejectsConflictingIPv6PinnedSpellings(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		ConfigType:  ConfigTypeDynamic,
		Alias:       "linux-dynamic",
		SSHUser:     "ops",
		AuthMethod:  AuthMethodKey,
		KeyPath:     "/keys/ops.pem",
		RuleProfile: "readonly-safe",
		PinnedHosts: map[string]string{
			"2001:db8::10":   testFingerprint,
			"[2001:DB8::10]": otherTestFingerprint,
		},
	}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected conflicting fingerprints for one address to be refused")
	}
	if !strings.Contains(err.Error(), "conflicting fingerprints") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoadHostConfigAcceptsBracketedIPv6HostIP(t *testing.T) {
	t.Parallel()

	for _, hostIP := range []string{"2001:db8::10", "[2001:db8::10]", "[2001:0DB8:0:0:0:0:0:10]"} {
		dir := t.TempDir()
		path := writeConfig(t, dir, "host.json", `{
  "alias": "test-host",
  "host_ip": "`+hostIP+`",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`"
}`)
		cfg, err := LoadHostConfig(path)
		if err != nil {
			t.Fatalf("load host config with host_ip %q: %v", hostIP, err)
		}
		if cfg.HostIP != "2001:db8::10" {
			t.Fatalf("expected normalized host_ip, got %q", cfg.HostIP)
		}
	}
}

func TestFingerprintForRejectsUnlistedHost(t *testing.T) {
	t.Parallel()

	cfg := &HostConfig{
		ConfigType:  ConfigTypeDynamic,
		PinnedHosts: map[string]string{"allowed.example.com": testFingerprint},
	}

	if _, err := cfg.FingerprintFor("other.example.com"); err == nil {
		t.Fatal("expected an unpinned host error")
	}
	if _, err := cfg.FingerprintFor("allowed.example.com.evil"); err == nil {
		t.Fatal("expected suffix hosts not to match a pinned name")
	}
	if _, err := cfg.FingerprintFor("allowed.example.com"); err != nil {
		t.Fatalf("expected the pinned host to resolve: %v", err)
	}
}
