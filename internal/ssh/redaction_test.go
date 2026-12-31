package ssh

import (
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

func TestExecuteAppliesRedactionToOutput(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	const secret = "password=synthetic-value"
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "login "+secret)

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey),
		gossh.FingerprintSHA256(hostKey.public))
	cfg.RedactionEnabled = true
	cfg.RedactionPatterns = []string{`password=\S+`}

	result, err := Execute(cfg, "uptime")
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if strings.Contains(result.Stdout, secret) || !strings.Contains(result.Stdout, "[REDACTED]") {
		t.Fatalf("expected the pattern to be redacted, got %q", result.Stdout)
	}
}

func TestExecuteRefusesOutputWhenRedactionPatternIsInvalid(t *testing.T) {
	t.Parallel()

	hostKey := newTestKey(t)
	clientKey := newTestKey(t)
	const secret = "password=synthetic-value"
	server := startFixtureServer(t, hostKey.signer, clientKey.public, "login "+secret)

	cfg := fixedHostConfig(t, server.addr(), writeKeyFile(t, clientKey),
		gossh.FingerprintSHA256(hostKey.public))
	cfg.RedactionEnabled = true
	cfg.RedactionPatterns = []string{`(password=\S+`}

	result, err := Execute(cfg, "uptime")
	if err == nil {
		t.Fatal("expected an invalid redaction pattern to return an error")
	}
	if result != nil {
		t.Fatalf("expected no output alongside the error, got %+v", result)
	}
	if !strings.Contains(err.Error(), "apply output redaction to stdout") ||
		!strings.Contains(err.Error(), "invalid redaction pattern") {
		t.Fatalf("unexpected error: %v", err)
	}
}
