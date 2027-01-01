package mcp

import (
	"strings"
	"testing"
	"time"
)

func TestStreamableSessionsEnforceCapAndIdleExpiry(t *testing.T) {
	current := time.Unix(1700000000, 0)
	sessions := newStreamableSessions(2, time.Minute)
	sessions.now = func() time.Time { return current }

	first := sessions.Generate()
	second := sessions.Generate()
	if !strings.HasPrefix(first, streamableSessionPrefix) || !strings.HasPrefix(second, streamableSessionPrefix) {
		t.Fatalf("session IDs lack the expected prefix: %q %q", first, second)
	}
	if first == second {
		t.Fatalf("session IDs are not unique: %q", first)
	}
	if third := sessions.Generate(); third != "" {
		t.Fatalf("session generated past the cap: %q", third)
	}
	if sessions.count() != 2 {
		t.Fatalf("session count = %d, want 2", sessions.count())
	}

	terminated, err := sessions.Validate(first)
	if err != nil || terminated {
		t.Fatalf("validate first session: terminated=%v err=%v", terminated, err)
	}

	current = current.Add(50 * time.Second)
	if terminated, err := sessions.Validate(first); err != nil || terminated {
		t.Fatalf("validate refreshed first session: terminated=%v err=%v", terminated, err)
	}
	current = current.Add(20 * time.Second)
	if _, err := sessions.Validate(second); err == nil {
		t.Fatal("second session still valid after its idle limit")
	}
	if sessions.count() != 1 {
		t.Fatalf("expired session was not pruned: count=%d", sessions.count())
	}
	if _, err := sessions.Validate("unknown-session"); err == nil {
		t.Fatal("unknown session was accepted")
	}

	if _, err := sessions.Terminate(first); err != nil {
		t.Fatalf("terminate first session: %v", err)
	}
	if _, err := sessions.Validate(first); err == nil {
		t.Fatal("terminated session was accepted")
	}
	if replacement := sessions.Generate(); replacement == "" {
		t.Fatal("a freed session slot was not reusable")
	}
}

func TestParseOriginAndPolicy(t *testing.T) {
	valid := map[string]string{
		"https://Example.COM:443":    "https://example.com",
		"http://example.com:80":      "http://example.com",
		"http://example.com:8080":    "http://example.com:8080",
		"http://[::1]:80":            "http://[::1]",
		"http://[::1]:8443":          "http://[::1]:8443",
		"https://client.example.com": "https://client.example.com",
	}
	for raw, want := range valid {
		got, err := parseOrigin(raw)
		if err != nil {
			t.Fatalf("parseOrigin(%q) error: %v", raw, err)
		}
		if got != want {
			t.Fatalf("parseOrigin(%q) = %q, want %q", raw, got, want)
		}
	}

	invalid := []string{
		"",
		" https://example.com",
		"https://example.com ",
		"null",
		"https://example.com/",
		"https://example.com/path",
		"https://example.com?query",
		"https://example.com#frag",
		"https://*.example.com",
		"https://a.example,https://b.example",
		"ftp://example.com",
		"https://user@example.com",
		"not-a-url",
	}
	for _, raw := range invalid {
		if got, err := parseOrigin(raw); err == nil {
			t.Fatalf("parseOrigin(%q) accepted invalid origin as %q", raw, got)
		}
	}

	policy, err := newOriginPolicy("https://aegis.example.com:8443/prefix", []string{"https://client.example.com"})
	if err != nil {
		t.Fatalf("newOriginPolicy: %v", err)
	}
	for _, allowed := range []string{
		"https://aegis.example.com:8443",
		"https://client.example.com",
		"https://CLIENT.example.com:443",
	} {
		if !policy.allows(allowed) {
			t.Fatalf("policy refused allowed origin %q", allowed)
		}
	}
	for _, refused := range []string{"https://evil.example", "https://client.example.com:8443", "null"} {
		if policy.allows(refused) {
			t.Fatalf("policy accepted refused origin %q", refused)
		}
	}

	if _, err := newOriginPolicy("https://aegis.example.com:8443", []string{"https://example.com/path"}); err == nil {
		t.Fatal("policy accepted an allowed origin with a path")
	} else if !strings.Contains(err.Error(), "AEGIS_SSE_ALLOWED_ORIGINS") {
		t.Fatalf("error does not name the setting: %v", err)
	}
}

func TestSSEConfigValidatesAllowedOrigins(t *testing.T) {
	base := SSEConfig{BaseURL: "https://aegis.example.com:8443", DisableTLS: false, TLSCertFile: "cert", TLSKeyFile: "key"}
	ok := base
	ok.AllowedOrigins = []string{"https://client.example.com"}
	if err := ok.validate(); err != nil {
		t.Fatalf("valid allowed origins refused: %v", err)
	}
	bad := base
	bad.AllowedOrigins = []string{"https://client.example.com/path"}
	if err := bad.validate(); err == nil {
		t.Fatal("invalid allowed origin accepted")
	} else if !strings.Contains(err.Error(), "AEGIS_SSE_ALLOWED_ORIGINS") {
		t.Fatalf("error does not name the setting: %v", err)
	}
}
