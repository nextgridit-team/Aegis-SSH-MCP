package firststart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mapEnv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestEnabledReadsAegisSetup(t *testing.T) {
	t.Parallel()

	cases := []struct {
		value   string
		want    bool
		wantErr string
	}{
		{"", false, ""},
		{"true", true, ""},
		{"1", true, ""},
		{"false", false, ""},
		{"0", false, ""},
		{"yes", false, "invalid boolean value for AEGIS_SETUP"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run("value="+tc.value, func(t *testing.T) {
			t.Parallel()
			got, err := Enabled(mapEnv(map[string]string{"AEGIS_SETUP": tc.value}))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Enabled error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Enabled: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Enabled = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestFromEnvReadsSettings(t *testing.T) {
	t.Parallel()

	values := map[string]string{
		"AEGIS_SETUP":                  "true",
		"AEGIS_SETUP_HOST_NAME":        " web-01 ",
		"AEGIS_SETUP_HOST_ADDRESS":     " 192.0.2.10 ",
		"AEGIS_SETUP_SSH_PORT":         "2222",
		"AEGIS_SETUP_SSH_USER":         "ops",
		"AEGIS_SETUP_HOST_FINGERPRINT": testFingerprint,
		"AEGIS_SETUP_PROFILE":          "debian-readonly",
		"AEGIS_SSE_BASE_URL":           "https://192.0.2.10:8443",
		"AEGIS_SSE_TLS_CERT_FILE":      "/config/certs/tls.crt",
		"AEGIS_SSE_TLS_KEY_FILE":       "/config/certs/tls.key",
		"AEGIS_SSE_DISABLE_TLS":        "false",
	}
	cfg, err := FromEnv(mapEnv(values), "/config/configs", "/rules")
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.HostName != "web-01" || cfg.HostAddress != "192.0.2.10" || cfg.SSHPort != "2222" {
		t.Fatalf("unexpected host settings: %+v", cfg)
	}
	if cfg.SSHUser != "ops" || cfg.Fingerprint != testFingerprint || cfg.Profile != "debian-readonly" {
		t.Fatalf("unexpected credentials or profile: %+v", cfg)
	}
	if cfg.KeysDir != filepath.Join("/config", "keys") {
		t.Fatalf("KeysDir = %q, want the sibling keys directory", cfg.KeysDir)
	}
	if cfg.BaseURL != "https://192.0.2.10:8443" || cfg.TLSCertFile != "/config/certs/tls.crt" {
		t.Fatalf("unexpected TLS settings: %+v", cfg)
	}
	if cfg.TLSKeyFile != "/config/certs/tls.key" || cfg.DisableTLS {
		t.Fatalf("unexpected TLS settings: %+v", cfg)
	}
	if cfg.ConfigsDir != "/config/configs" || cfg.RulesDir != "/rules" {
		t.Fatalf("unexpected directories: %+v", cfg)
	}
	if cfg.Log != os.Stderr {
		t.Fatal("Log writer should write to standard error")
	}
}

func TestFromEnvAppliesDefaultsAndOverrides(t *testing.T) {
	t.Parallel()

	values := map[string]string{
		"AEGIS_SETUP_HOST_NAME": "web-01",
		"AEGIS_KEYS_DIR":        "/data/keys",
	}
	cfg, err := FromEnv(mapEnv(values), "/config/configs", "/rules")
	if err != nil {
		t.Fatalf("FromEnv: %v", err)
	}
	if cfg.SSHPort != "22" || cfg.Profile != "readonly-safe" {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if cfg.KeysDir != "/data/keys" {
		t.Fatalf("KeysDir = %q, want AEGIS_KEYS_DIR", cfg.KeysDir)
	}
	if cfg.DisableTLS {
		t.Fatal("DisableTLS should default to false")
	}
}

func TestFromEnvRejectsInvalidDisableTLSBool(t *testing.T) {
	t.Parallel()

	values := map[string]string{"AEGIS_SSE_DISABLE_TLS": "sometimes"}
	_, err := FromEnv(mapEnv(values), "/config/configs", "/rules")
	if err == nil || !strings.Contains(err.Error(), "invalid boolean value for AEGIS_SSE_DISABLE_TLS") {
		t.Fatalf("FromEnv error = %v, want invalid boolean error", err)
	}
}
