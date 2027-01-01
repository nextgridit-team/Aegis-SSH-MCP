package redact

import (
	"strings"
	"testing"
)

func TestApplyReplacesMatches(t *testing.T) {
	t.Parallel()

	const secret = "password=synthetic-value"

	got, err := Apply("login "+secret, []string{`password=\S+`})
	if err != nil {
		t.Fatalf("apply redaction: %v", err)
	}
	if strings.Contains(got, secret) || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected the pattern to be redacted, got %q", got)
	}

	got, err = Apply("token=SYNTHETIC-123 ok", []string{`(?i)token=\S+`})
	if err != nil {
		t.Fatalf("apply redaction: %v", err)
	}
	if got != "[REDACTED] ok" {
		t.Fatalf("unexpected redacted text: %q", got)
	}
}

func TestRecommendedPrivateKeyPatternRedactsWholeBlock(t *testing.T) {
	t.Parallel()

	const pattern = `-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`
	const body = "SYNTHETIC-KEY-BODY-8a2f"
	input := "cat > key <<'EOF'\n-----BEGIN OPENSSH PRIVATE KEY-----\n" + body + "\n-----END OPENSSH PRIVATE KEY-----\nEOF"

	got, err := Apply(input, []string{pattern})
	if err != nil {
		t.Fatalf("apply redaction: %v", err)
	}
	if strings.Contains(got, body) || strings.Contains(got, "BEGIN OPENSSH PRIVATE KEY") || strings.Contains(got, "END OPENSSH PRIVATE KEY") {
		t.Fatalf("private key block was not fully redacted: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") || !strings.Contains(got, "EOF") {
		t.Fatalf("unexpected redacted output: %q", got)
	}
}

func TestApplyRejectsInvalidPattern(t *testing.T) {
	t.Parallel()

	const text = "password=synthetic-value"

	cases := []struct {
		name     string
		patterns []string
	}{
		{name: "only invalid", patterns: []string{`(password=\S+`}},
		{name: "valid then invalid", patterns: []string{`(?i)token=\S+`, `(`}},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Apply(text, tc.patterns)
			if err == nil {
				t.Fatal("expected an invalid redaction pattern to return an error")
			}
			if got != "" {
				t.Fatalf("expected no output alongside the error, got %q", got)
			}
			if !strings.Contains(err.Error(), "invalid redaction pattern") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
