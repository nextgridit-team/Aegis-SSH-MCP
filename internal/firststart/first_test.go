package firststart

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/config"
)

// testFingerprint is a syntactically valid SHA256 host key fingerprint that
// is not the all-zero placeholder.
const testFingerprint = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"

type fixture struct {
	root    string
	configs string
	keys    string
	rules   string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	root := t.TempDir()
	rules := filepath.Join(root, "rules")
	if err := os.MkdirAll(rules, 0o700); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	profile := filepath.Join(rules, "readonly-safe.json")
	if err := os.WriteFile(profile, []byte(`{"profile_name":"readonly-safe"}`), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	return fixture{
		root:    root,
		configs: filepath.Join(root, "configs"),
		keys:    filepath.Join(root, "keys"),
		rules:   rules,
	}
}

// config returns a valid first-start configuration writing to log.
func (f fixture) config(log *bytes.Buffer) Config {
	return Config{
		ConfigsDir:  f.configs,
		KeysDir:     f.keys,
		RulesDir:    f.rules,
		HostName:    "example-host",
		HostAddress: "192.0.2.10",
		SSHPort:     "22",
		SSHUser:     "ops",
		Fingerprint: testFingerprint,
		Profile:     "readonly-safe",
		BaseURL:     "https://192.0.2.10:8443",
		TLSCertFile: filepath.Join(f.root, "certs", "tls.crt"),
		TLSKeyFile:  filepath.Join(f.root, "certs", "tls.key"),
		Log:         log,
	}
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %04o, want %04o", path, got, want)
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestRunCreatesFirstHostKeyTokenAndCertificate(t *testing.T) {
	t.Parallel()

	f := newFixture(t)
	var log bytes.Buffer
	cfg := f.config(&log)
	if err := Run(cfg); err != nil {
		t.Fatalf("Run: %v", err)
	}

	configPath := filepath.Join(f.configs, "example-host.json")
	keyPath := filepath.Join(f.keys, "example-host_ed25519")
	pubPath := keyPath + ".pub"
	checkMode(t, f.configs, dirMode)
	checkMode(t, f.keys, dirMode)
	checkMode(t, configPath, secretFileMode)
	checkMode(t, keyPath, secretFileMode)
	checkMode(t, pubPath, secretFileMode)
	checkMode(t, cfg.TLSCertFile, publicFileMode)
	checkMode(t, cfg.TLSKeyFile, secretFileMode)
	checkMode(t, filepath.Dir(cfg.TLSCertFile), dirMode)

	loaded, err := config.LoadHostConfig(configPath)
	if err != nil {
		t.Fatalf("LoadHostConfig: %v", err)
	}
	if loaded.Alias != "example-host" || loaded.HostIP != "192.0.2.10" || loaded.AuthMethod != config.AuthMethodKey {
		t.Fatalf("unexpected host fields: %+v", loaded)
	}
	if loaded.SSHPort != 22 || loaded.SSHUser != "ops" || loaded.RuleProfile != "readonly-safe" {
		t.Fatalf("unexpected host settings: %+v", loaded)
	}
	if loaded.KeyPath != keyPath || loaded.HostKeyFingerprint != testFingerprint {
		t.Fatalf("unexpected key or fingerprint: %+v", loaded)
	}
	if len(loaded.APIKeys) != 1 || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(loaded.APIKeys[0].Key) {
		t.Fatalf("token shape is wrong: %q", loaded.APIKeys)
	}

	checkGeneratedKey(t, keyPath, pubPath)
	checkGeneratedCertificate(t, cfg, []string{"localhost"}, []string{"127.0.0.1", "::1", "192.0.2.10"})

	logText := log.String()
	if strings.Contains(logText, loaded.APIKeys[0].Key) {
		t.Fatal("the bearer token was written to the setup log")
	}
	if strings.Contains(logText, "PRIVATE KEY") || strings.Contains(logText, string(readFile(t, keyPath))) {
		t.Fatal("private key material was written to the setup log")
	}
	if !strings.Contains(logText, configPath) || !strings.Contains(logText, pubPath) {
		t.Fatalf("setup log does not name the created files: %s", logText)
	}
}

func checkGeneratedKey(t *testing.T, keyPath, pubPath string) {
	t.Helper()
	signer, err := ssh.ParsePrivateKey(readFile(t, keyPath))
	if err != nil {
		t.Fatalf("parse generated private key: %v", err)
	}
	parsed, comment, options, rest, err := ssh.ParseAuthorizedKey(readFile(t, pubPath))
	if err != nil {
		t.Fatalf("parse generated public key: %v", err)
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), parsed.Marshal()) {
		t.Fatal("generated public key does not match the private key")
	}
	if parsed.Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("generated key type is %q, want ed25519", parsed.Type())
	}
	if comment != "aegis-ssh-mcp example-host" || len(options) != 0 || len(rest) != 0 {
		t.Fatalf("public key line has unexpected comment %q, options %v or trailing data %q", comment, options, rest)
	}
}

func checkGeneratedCertificate(t *testing.T, cfg Config, wantDNS, wantIPs []string) {
	t.Helper()
	if _, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil {
		t.Fatalf("load generated certificate pair: %v", err)
	}
	block, _ := pem.Decode(readFile(t, cfg.TLSCertFile))
	if block == nil {
		t.Fatal("certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	for _, name := range wantDNS {
		if !slices.Contains(cert.DNSNames, name) {
			t.Fatalf("certificate DNS names %v do not include %q", cert.DNSNames, name)
		}
	}
	for _, raw := range wantIPs {
		ip := net.ParseIP(raw)
		found := slices.ContainsFunc(cert.IPAddresses, func(existing net.IP) bool { return existing.Equal(ip) })
		if !found {
			t.Fatalf("certificate IPs %v do not include %s", cert.IPAddresses, raw)
		}
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		t.Fatalf("certificate is not a server certificate: %v", cert.ExtKeyUsage)
	}
	if cert.IsCA {
		t.Fatal("generated certificate must not be a CA")
	}
}
