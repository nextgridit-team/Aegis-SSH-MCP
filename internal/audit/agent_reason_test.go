package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAgentReasonIsOneLineAndBounded(t *testing.T) {
	t.Parallel()

	multiLine := "first line\nsecond line\r\nthird\x00line\tend"
	got := AgentReason(multiLine)
	if strings.ContainsAny(got, "\n\r\t\x00") {
		t.Fatalf("agent reason still contains control characters: %q", got)
	}
	if got != "first line second line third line end" {
		t.Fatalf("unexpected normalized agent reason: %q", got)
	}

	long := strings.Repeat("x", maxReasonLength+120)
	bounded := AgentReason(long)
	if len(bounded) != maxReasonLength {
		t.Fatalf("expected %d characters, got %d", maxReasonLength, len(bounded))
	}
	if bounded != strings.Repeat("x", maxReasonLength) {
		t.Fatalf("unexpected truncated agent reason: %q", bounded)
	}
}

func TestAgentReasonCannotForgeASecondAuditRecord(t *testing.T) {
	t.Parallel()

	forged := `{"timestamp":"2000-01-01T00:00:00Z","decision":"PASS"}`
	forged += "\n" + `{"actor":"attacker","operation_class":"rm","decision":"PASS"}`
	logged := AgentReason(forged)

	var buf bytes.Buffer
	logger := NewWithWriter(&buf)
	logger.Log(Entry{
		Actor:          ActorID("caller"),
		ConfiguredHost: "alpha-host",
		OperationClass: "uptime",
		Decision:       "PASS",
		AgentReason:    logged,
	})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected one audit line, got %d: %s", len(lines), buf.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("decode audit line: %v", err)
	}
	if decoded["agent_reason"] != logged {
		t.Fatalf("agent_reason not preserved as a JSON value: %v", decoded["agent_reason"])
	}
	if strings.Contains(logged, "\n") {
		t.Fatalf("agent reason kept a line break: %q", logged)
	}
}
