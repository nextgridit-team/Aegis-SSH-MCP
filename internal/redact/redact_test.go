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
