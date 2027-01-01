package firststart

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunNeverReplacesExistingFiles(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var firstLog bytes.Buffer
	cfg := f.config(&firstLog)
	if err := Run(cfg); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	configPath := filepath.Join(f.configs, "example-host.json")
	keyPath := filepath.Join(f.keys, "example-host_ed25519")
	pubPath := keyPath + ".pub"
	before := map[string][]byte{
		configPath:      readFile(t, configPath),
		keyPath:         readFile(t, keyPath),
		pubPath:         readFile(t, pubPath),
		cfg.TLSCertFile: readFile(t, cfg.TLSCertFile),
		cfg.TLSKeyFile:  readFile(t, cfg.TLSKeyFile),
	}

	second := f.config(&bytes.Buffer{})
	second.HostAddress = "198.51.100.20"
	second.SSHUser = "nobody"
	second.BaseURL = "https://other.example.com:8443"
	if err := Run(second); err != nil {
		t.Fatalf("second Run: %v", err)
	}
	for path, want := range before {
		if got := readFile(t, path); !bytes.Equal(got, want) {
			t.Fatalf("second Run changed %s", path)
		}
	}
}

func TestRunAddsSecondHostWithoutChangingTheFirst(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	cfg := f.config(&bytes.Buffer{})
	if err := Run(cfg); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	firstConfig := readFile(t, filepath.Join(f.configs, "example-host.json"))

	second := cfg
	second.HostName = "db-01"
	second.HostAddress = "198.51.100.20"
	second.SSHUser = "dba"
	if err := Run(second); err != nil {
		t.Fatalf("second host Run: %v", err)
	}
	if got := readFile(t, filepath.Join(f.configs, "example-host.json")); !bytes.Equal(got, firstConfig) {
		t.Fatal("adding a second host changed the first host config")
	}
	if _, err := os.Stat(filepath.Join(f.keys, "db-01_ed25519")); err != nil {
		t.Fatalf("second host key was not created: %v", err)
	}
}

func TestRunReportsMissingAndInvalidSettings(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{"missing host name", func(c *Config) { c.HostName = "" }, "AEGIS_SETUP_HOST_NAME is required"},
		{"invalid host name", func(c *Config) { c.HostName = "Bad_Name" }, "AEGIS_SETUP_HOST_NAME is not valid"},
		{"missing host address", func(c *Config) { c.HostAddress = "" }, "AEGIS_SETUP_HOST_ADDRESS is required"},
		{"invalid host address", func(c *Config) { c.HostAddress = "-bad host" }, "AEGIS_SETUP_HOST_ADDRESS is not valid"},
		{"zero ssh port", func(c *Config) { c.SSHPort = "0" }, "AEGIS_SETUP_SSH_PORT is not valid"},
		{"leading zero ssh port", func(c *Config) { c.SSHPort = "022" }, "AEGIS_SETUP_SSH_PORT is not valid"},
		{"large ssh port", func(c *Config) { c.SSHPort = "70000" }, "AEGIS_SETUP_SSH_PORT is not valid"},
		{"text ssh port", func(c *Config) { c.SSHPort = "ssh" }, "AEGIS_SETUP_SSH_PORT is not valid"},
		{"missing ssh user", func(c *Config) { c.SSHUser = "" }, "AEGIS_SETUP_SSH_USER is required"},
		{"invalid ssh user", func(c *Config) { c.SSHUser = "-root" }, "AEGIS_SETUP_SSH_USER is not valid"},
		{"missing fingerprint", func(c *Config) { c.Fingerprint = "" }, "AEGIS_SETUP_HOST_FINGERPRINT is required"},
		{"malformed fingerprint", func(c *Config) { c.Fingerprint = "SHA256:short" }, "AEGIS_SETUP_HOST_FINGERPRINT is not valid"},
		{"placeholder fingerprint", func(c *Config) {
			c.Fingerprint = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		}, "placeholder"},
		{"invalid profile syntax", func(c *Config) { c.Profile = "../etc" }, "AEGIS_SETUP_PROFILE is not valid"},
		{"missing profile", func(c *Config) { c.Profile = "not-a-profile" }, "does not exist in the rule directory"},
		{"missing client address", func(c *Config) { c.BaseURL = "" }, "AEGIS_SSE_BASE_URL is required"},
		{"plain http client address", func(c *Config) { c.BaseURL = "http://192.0.2.10:8443" }, "AEGIS_SSE_BASE_URL is not valid"},
		{"client address without host", func(c *Config) { c.BaseURL = "https://" }, "AEGIS_SSE_BASE_URL is not valid"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			var log bytes.Buffer
			cfg := f.config(&log)
			tc.mutate(&cfg)
			err := Run(cfg)
			if err == nil {
				t.Fatalf("Run succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
			if _, statErr := os.Stat(filepath.Join(f.configs, "example-host.json")); !errors.Is(statErr, fs.ErrNotExist) {
				t.Fatalf("config file exists after refused run: %v", statErr)
			}
			if _, statErr := os.Stat(filepath.Join(f.keys, "example-host_ed25519")); !errors.Is(statErr, fs.ErrNotExist) {
				t.Fatalf("key file exists after refused run: %v", statErr)
			}
			if log.Len() != 0 {
				t.Fatalf("refused run wrote log output: %s", log.String())
			}
		})
	}
}

func TestRunRefusesExistingKeyWithoutConfig(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if err := os.MkdirAll(f.keys, 0o700); err != nil {
		t.Fatalf("mkdir keys: %v", err)
	}
	keyPath := filepath.Join(f.keys, "example-host_ed25519")
	sentinel := []byte("existing key")
	if err := os.WriteFile(keyPath, sentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	err := Run(f.config(&bytes.Buffer{}))
	if err == nil || !strings.Contains(err.Error(), "refusing to replace existing file") {
		t.Fatalf("Run error = %v, want refusal naming the existing key", err)
	}
	if got := readFile(t, keyPath); !bytes.Equal(got, sentinel) {
		t.Fatal("existing key was replaced")
	}
	if _, statErr := os.Stat(filepath.Join(f.configs, "example-host.json")); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("config was created beside an existing key: %v", statErr)
	}
}

func TestRunKeepsExistingConfigWhenSettingsAreCleared(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	if err := Run(f.config(&bytes.Buffer{})); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	configPath := filepath.Join(f.configs, "example-host.json")
	before := readFile(t, configPath)
	cleared := f.config(&bytes.Buffer{})
	cleared.HostAddress = ""
	cleared.SSHUser = ""
	cleared.Fingerprint = ""
	cleared.Profile = ""
	cleared.BaseURL = ""
	if err := Run(cleared); err != nil {
		t.Fatalf("restart with cleared settings failed: %v", err)
	}
	if got := readFile(t, configPath); !bytes.Equal(got, before) {
		t.Fatal("existing config changed on restart")
	}
}

func TestRunKeepsExistingCertificateWhenSettingsAreCleared(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	cfg := f.config(&bytes.Buffer{})
	if err := Run(cfg); err != nil {
		t.Fatalf("first Run: %v", err)
	}
	beforeCert := readFile(t, cfg.TLSCertFile)
	beforeKey := readFile(t, cfg.TLSKeyFile)
	cleared := cfg
	cleared.HostAddress = ""
	cleared.SSHUser = ""
	cleared.Fingerprint = ""
	cleared.Profile = ""
	cleared.BaseURL = ""
	if err := Run(cleared); err != nil {
		t.Fatalf("restart with cleared settings failed: %v", err)
	}
	if got := readFile(t, cfg.TLSCertFile); !bytes.Equal(got, beforeCert) {
		t.Fatal("existing certificate changed on restart")
	}
	if got := readFile(t, cfg.TLSKeyFile); !bytes.Equal(got, beforeKey) {
		t.Fatal("existing certificate key changed on restart")
	}
}

func TestRunSkipsCertificateWithoutConfiguredPaths(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	cfg := f.config(&bytes.Buffer{})
	cfg.TLSCertFile = ""
	cfg.TLSKeyFile = ""
	cfg.BaseURL = ""
	if err := Run(cfg); err != nil {
		t.Fatalf("Run without certificate paths: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.configs, "example-host.json")); err != nil {
		t.Fatalf("host config was not created: %v", err)
	}
}

func TestRunRefusesHalfPresentTLSFiles(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	cfg := f.config(&bytes.Buffer{})
	if err := os.MkdirAll(filepath.Dir(cfg.TLSCertFile), 0o700); err != nil {
		t.Fatalf("mkdir certs: %v", err)
	}
	sentinel := []byte("existing cert")
	if err := os.WriteFile(cfg.TLSCertFile, sentinel, 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	err := Run(cfg)
	if err == nil || !strings.Contains(err.Error(), "TLS certificate files are incomplete") {
		t.Fatalf("Run error = %v, want incomplete TLS pair refusal", err)
	}
	if got := readFile(t, cfg.TLSCertFile); !bytes.Equal(got, sentinel) {
		t.Fatal("existing certificate was replaced")
	}
	if _, statErr := os.Stat(cfg.TLSKeyFile); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("TLS key was created beside an existing certificate: %v", statErr)
	}
}

func TestRunSkipsCertificateWhenTLSIsDisabled(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	cfg := f.config(&bytes.Buffer{})
	cfg.DisableTLS = true
	if err := Run(cfg); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if _, err := os.Stat(cfg.TLSCertFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("certificate was created with TLS disabled: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.configs, "example-host.json")); err != nil {
		t.Fatalf("host config was not created: %v", err)
	}
}

func TestCertificateNamesFollowTheClientAddress(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		baseURL  string
		wantDNS  string
		wantIP   string
		notInDNS string
	}{
		{"hostname", "https://unraid.example.com:8443", "unraid.example.com", "", "192.0.2.10"},
		{"ipv4", "https://192.0.2.10:8443", "localhost", "192.0.2.10", "unraid.example.com"},
		{"empty", "", "localhost", "127.0.0.1", ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			template, err := certificateTemplate(tc.baseURL)
			if err != nil {
				t.Fatalf("certificateTemplate: %v", err)
			}
			if !containsString(template.DNSNames, tc.wantDNS) {
				t.Fatalf("DNS names %v do not include %q", template.DNSNames, tc.wantDNS)
			}
			if tc.wantIP != "" && !containsIP(template, tc.wantIP) {
				t.Fatalf("IP addresses %v do not include %s", template.IPAddresses, tc.wantIP)
			}
			if tc.notInDNS != "" && containsString(template.DNSNames, tc.notInDNS) {
				t.Fatalf("DNS names %v unexpectedly include %q", template.DNSNames, tc.notInDNS)
			}
		})
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func containsIP(template *x509.Certificate, raw string) bool {
	for _, ip := range template.IPAddresses {
		if ip.String() == raw {
			return true
		}
	}
	return false
}

func TestRunRemovesCreatedKeyFilesWhenConfigCannotBeWritten(t *testing.T) {
	t.Parallel()

	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFixture(t)
	if err := os.MkdirAll(f.configs, 0o500); err != nil {
		t.Fatalf("mkdir configs: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(f.configs, 0o700); err != nil {
			t.Errorf("restore configs mode: %v", err)
		}
	})
	err := Run(f.config(&bytes.Buffer{}))
	if err == nil {
		t.Fatal("Run succeeded with an unwritable configs directory")
	}
	entries, readErr := os.ReadDir(f.keys)
	if readErr != nil && !errors.Is(readErr, fs.ErrNotExist) {
		t.Fatalf("read keys dir: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("key files survived a failed config write: %v", entries)
	}
}

func TestCertificatePEMIsSelfSigned(t *testing.T) {
	t.Parallel()

	certPEM, keyPEM, err := selfSignedPair("https://192.0.2.10:8443")
	if err != nil {
		t.Fatalf("selfSignedPair: %v", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("certificate PEM is empty")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "192.0.2.10", Roots: pool}); err != nil {
		t.Fatalf("certificate does not verify as self-signed for its address: %v", err)
	}
	if !strings.Contains(string(keyPEM), "PRIVATE KEY") {
		t.Fatal("private key PEM is missing")
	}
}
