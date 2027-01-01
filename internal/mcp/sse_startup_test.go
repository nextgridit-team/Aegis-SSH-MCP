package mcp

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/audit"
)

func TestStartSSERejectsInvalidBaseURLAndTLSSettings(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})

	cases := []struct {
		name    string
		cfg     SSEConfig
		wantErr string
	}{
		{
			name: "missing base URL",
			cfg: SSEConfig{
				TLSCertFile: "/certs/tls.crt",
				TLSKeyFile:  "/certs/tls.key",
			},
			wantErr: "AEGIS_SSE_BASE_URL is required for SSE transport",
		},
		{
			name: "unparseable base URL",
			cfg: SSEConfig{
				BaseURL:     "https://%zz",
				TLSCertFile: "/certs/tls.crt",
				TLSKeyFile:  "/certs/tls.key",
			},
			wantErr: "parse AEGIS_SSE_BASE_URL",
		},
		{
			name: "http base URL with TLS enabled",
			cfg: SSEConfig{
				BaseURL:     "http://127.0.0.1:8443",
				TLSCertFile: "/certs/tls.crt",
				TLSKeyFile:  "/certs/tls.key",
			},
			wantErr: "must use https:// when TLS is enabled",
		},
		{
			name: "https base URL with TLS disabled",
			cfg: SSEConfig{
				BaseURL:    "https://127.0.0.1:8443",
				DisableTLS: true,
			},
			wantErr: "must use http:// when AEGIS_SSE_DISABLE_TLS=true",
		},
		{
			name: "missing TLS certificate setting",
			cfg: SSEConfig{
				BaseURL:    "https://127.0.0.1:8443",
				TLSKeyFile: "/certs/tls.key",
			},
			wantErr: "AEGIS_SSE_TLS_CERT_FILE is required for SSE transport",
		},
		{
			name: "missing TLS key setting",
			cfg: SSEConfig{
				BaseURL:     "https://127.0.0.1:8443",
				TLSCertFile: "/certs/tls.crt",
			},
			wantErr: "AEGIS_SSE_TLS_KEY_FILE is required for SSE transport",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := h.server.StartSSE(tc.cfg)
			if err == nil {
				t.Fatal("expected start-up validation error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestStartSSERequiresAtLeastOneAPIKey(t *testing.T) {
	root := t.TempDir()
	configsDir := filepath.Join(root, "configs")
	rulesDir := filepath.Join(root, "rules")
	for _, dir := range []string{configsDir, rulesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}

	server, err := NewAegisServer(configsDir, rulesDir, audit.NewWithWriter(io.Discard))
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	t.Cleanup(server.Stop)

	err = server.StartSSE(SSEConfig{
		Addr:       "127.0.0.1:0",
		BaseURL:    "http://127.0.0.1:8443",
		DisableTLS: true,
	})
	if err == nil {
		t.Fatal("expected SSE start-up to refuse an empty api_keys set")
	}
	if !strings.Contains(err.Error(), "SSE transport requires at least one api_keys entry") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestStartSSEReportsUnloadableTLSCertificate(t *testing.T) {
	h := newIsolationHarness(t, harnessOptions{alphaOutput: "alpha-up", betaOutput: "beta-up"})
	missingDir := filepath.Join(t.TempDir(), "absent")

	err := h.server.StartSSE(SSEConfig{
		Addr:        "127.0.0.1:0",
		BaseURL:     "https://127.0.0.1:8443",
		TLSCertFile: filepath.Join(missingDir, "tls.crt"),
		TLSKeyFile:  filepath.Join(missingDir, "tls.key"),
	})
	if err == nil {
		t.Fatal("expected TLS start-up to fail for a missing certificate file")
	}
	if !strings.Contains(err.Error(), "tls.crt") {
		t.Fatalf("unexpected error: %v", err)
	}
}
