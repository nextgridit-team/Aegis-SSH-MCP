package config

import "testing"

func TestRequireReasonDefaultsToTrueAndCanBeDisabled(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	defaultPath := writeConfig(t, dir, "default.json", `{
  "alias": "default-host",
  "host_ip": "192.168.1.10",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`"
}`)
	cfg, err := LoadHostConfig(defaultPath)
	if err != nil {
		t.Fatalf("load default config: %v", err)
	}
	if !cfg.RequiresReason() {
		t.Fatal("require_reason must default to true")
	}

	optionalPath := writeConfig(t, dir, "optional.json", `{
  "alias": "optional-host",
  "host_ip": "192.168.1.11",
  "ssh_user": "root",
  "auth_method": "key",
  "key_path": "/keys/test.pem",
  "rule_profile": "readonly-safe",
  "host_key_fingerprint": "`+testFingerprint+`",
  "require_reason": false
}`)
	cfg, err = LoadHostConfig(optionalPath)
	if err != nil {
		t.Fatalf("load optional config: %v", err)
	}
	if cfg.RequiresReason() {
		t.Fatal("require_reason=false must make the reason optional")
	}
}
