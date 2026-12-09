package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestActorIDIsStableAndNonReversible(t *testing.T) {
	t.Parallel()

	const token = "synthetic-caller-token-91c4"

	first := ActorID(token)
	second := ActorID(token)
	if first != second {
		t.Fatalf("actor label is not stable: %q != %q", first, second)
	}
	if strings.Contains(first, token) || strings.Contains(first, "synthetic") {
		t.Fatalf("actor label leaks the credential: %q", first)
	}
	if got := ActorID(""); got != "local-stdio" {
		t.Fatalf("expected local-stdio label, got %q", got)
	}
	if ActorID("another-token") == first {
		t.Fatal("distinct caller keys must produce distinct actor labels")
	}
}

func TestOperationClassRejectsInjectedContent(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"uptime":                     "uptime",
		"systemctl":                  "systemctl",
		"tool.name-with_underscores": "tool.name-with_underscores",
		"--secret=value":             "unclassified",
		"name with space":            "unclassified",
		strings.Repeat("a", 33):      "unclassified",
		"":                           "unclassified",
	}
	for in, want := range cases {
		if got := OperationClass(in); got != want {
			t.Fatalf("OperationClass(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReasonIsBounded(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("x", maxReasonLength+50)
	got := Reason(long)
	if len(got) > maxReasonLength+len(" ...[truncated]") {
		t.Fatalf("reason not bounded: %d chars", len(got))
	}
	if !strings.HasSuffix(got, "...[truncated]") {
		t.Fatalf("expected truncation suffix, got %q", got)
	}
}

func TestEntryNeverMarshalsCommandOrOutputFields(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := NewWithWriter(&buf)
	logger.Log(Entry{
		CorrelationID:  "0123456789abcdef0123456789abcdef",
		Actor:          ActorID("caller"),
		ConfiguredHost: "alpha-host",
		OperationClass: "uptime",
		Decision:       "PASS",
		DurationMs:     3,
	})

	var decoded map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &decoded); err != nil {
		t.Fatalf("decode entry: %v", err)
	}
	for _, forbidden := range []string{"command_requested", "output_summary", "arguments", "output"} {
		if _, exists := decoded[forbidden]; exists {
			t.Fatalf("audit entry must not contain %q: %s", forbidden, buf.String())
		}
	}
	for _, required := range []string{"timestamp", "correlation_id", "actor", "configured_host", "operation_class", "decision", "duration_ms"} {
		if _, exists := decoded[required]; !exists {
			t.Fatalf("audit entry missing %q: %s", required, buf.String())
		}
	}
}

func TestNewCorrelationIDIsRandomHex(t *testing.T) {
	t.Parallel()

	first := NewCorrelationID()
	second := NewCorrelationID()
	if len(first) != 32 || len(second) != 32 {
		t.Fatalf("unexpected correlation ID length: %q %q", first, second)
	}
	if first == second {
		t.Fatal("correlation IDs must differ per request")
	}
}
