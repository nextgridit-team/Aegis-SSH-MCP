package redact

import "testing"

func TestApplyReplacesMatchesAndSkipsInvalidPatterns(t *testing.T) {
	t.Parallel()

	got := Apply("token=SYNTHETIC-123 ok", []string{`(?i)token=\S+`, `(`})
	if got != "[REDACTED] ok" {
		t.Fatalf("unexpected redacted text: %q", got)
	}
}
