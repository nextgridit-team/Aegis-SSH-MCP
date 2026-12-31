package ssh

import (
	"strings"
	"testing"
)

func TestApplyRedactionReplacesMatches(t *testing.T) {
	t.Parallel()

	const secret = "password=synthetic-value"

	got, err := applyRedaction("login "+secret, []string{`password=\S+`})
	if err != nil {
		t.Fatalf("apply redaction: %v", err)
	}
	if strings.Contains(got, secret) || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected the pattern to be redacted, got %q", got)
	}
}

func TestApplyRedactionRejectsInvalidPattern(t *testing.T) {
	t.Parallel()

	const text = "password=synthetic-value"

	got, err := applyRedaction(text, []string{`(password=\S+`})
	if err == nil {
		t.Fatal("expected an invalid redaction pattern to return an error")
	}
	if got != "" {
		t.Fatalf("expected no output alongside the error, got %q", got)
	}
	if !strings.Contains(err.Error(), "invalid redaction pattern") {
		t.Fatalf("unexpected error: %v", err)
	}
}
