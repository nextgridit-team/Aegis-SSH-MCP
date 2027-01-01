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

func TestAgentReasonCollapsesNonPrintableCharacters(t *testing.T) {
	t.Parallel()

	invisible := []string{
		"\u200b", // zero width space
		"\ufeff", // byte order mark
		"\u00ad", // soft hyphen
		"\u180e", // mongolian vowel separator
		"\u2060", // word joiner
		"\u202e", // right-to-left override
		"\u2066\u2069",
		"\ufe00",     // variation selector-1
		"\ufe0f",     // variation selector-16
		"\U000e0100", // variation selector supplement
		"\u034f",     // combining grapheme joiner
		"\u0301",     // combining acute accent alone
		"\u093e",     // spacing combining mark alone
		"\u17b4",     // khmer vowel inherent aq
		"\u180b",     // mongolian free variation selector one
		"\u115f",     // hangul choseong filler
		"\u1160",     // hangul jungseong filler
		"\u3164",     // hangul filler
		"\uffa0",     // halfwidth hangul filler
		"\u2800",     // braille pattern blank
		"\U00013441", // egyptian hieroglyph full blank
		"\U0001d159", // musical symbol null notehead
	}
	for _, value := range invisible {
		if got := AgentReason(value); got != "" {
			t.Fatalf("reason %q with no printable character normalized to %q, want empty", value, got)
		}
		if got := AgentReason(" \u00a0" + value + "\t\u3000"); got != "" {
			t.Fatalf("reason %q with only spaces and invisible characters normalized to %q, want empty", value, got)
		}
	}

	if got := AgentReason("check\u200bdisk\u202e"); got != "check disk" {
		t.Fatalf("invisible characters inside a reason were not collapsed: %q", got)
	}
	if got := AgentReason("检查磁盘 café \u2705"); got != "检查磁盘 café \u2705" {
		t.Fatalf("printable non-ASCII characters were changed: %q", got)
	}
	if got := AgentReason("cafe\u0301"); got != "cafe\u0301" {
		t.Fatalf("attached combining mark was changed: %q", got)
	}
	if got := AgentReason("e\u0301\u0323"); got != "e\u0301\u0323" {
		t.Fatalf("multiple attached combining marks were changed: %q", got)
	}
	if got := AgentReason("\u0301check"); got != "check" {
		t.Fatalf("unattached leading combining mark was not dropped: %q", got)
	}
	if got := AgentReason("check \u0301 disk"); got != "check disk" {
		t.Fatalf("unattached combining mark after a space was not collapsed: %q", got)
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
