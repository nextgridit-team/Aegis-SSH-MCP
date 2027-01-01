package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCommandIsOneLineAndRemovesNonPrintableCharacters(t *testing.T) {
	t.Parallel()

	got := Command("uptime\nsecond\r\nthird\x00\t\u202eecho \u200bend")
	if strings.ContainsAny(got, "\n\r\t\x00") {
		t.Fatalf("command still contains control characters: %q", got)
	}
	if strings.ContainsRune(got, '\u202e') || strings.ContainsRune(got, '\u200b') {
		t.Fatalf("command still contains invisible format characters: %q", got)
	}
	if got != "uptime second third echo end" {
		t.Fatalf("unexpected normalized command: %q", got)
	}
	if invisible := Command("\u200b\u202e\x00"); invisible != "" {
		t.Fatalf("command with no printable character normalized to %q, want empty", invisible)
	}
}

func TestCommandBoundIsLiteral2000Characters(t *testing.T) {
	t.Parallel()

	atLimit := strings.Repeat("x", 2000)
	if got := Command(atLimit); got != atLimit {
		t.Fatalf("a 2000-character command was changed: length %d", utf8.RuneCountInString(got))
	}

	overLimit := strings.Repeat("x", 2001)
	got := Command(overLimit)
	if utf8.RuneCountInString(got) != 2000 {
		t.Fatalf("shortened command has %d characters, want 2000", utf8.RuneCountInString(got))
	}
	if !strings.HasSuffix(got, " ...[truncated]") {
		t.Fatalf("shortened command is not marked: %q", got[len(got)-20:])
	}

	multibyte := strings.Repeat("é", 2000)
	if len(multibyte) == 2000 {
		t.Fatal("fixture is not multibyte")
	}
	if got := Command(multibyte); got != multibyte {
		t.Fatalf("2000 multibyte characters were shortened to %d characters", utf8.RuneCountInString(got))
	}
}

func TestCommandCannotForgeASecondAuditRecord(t *testing.T) {
	t.Parallel()

	forged := `{"timestamp":"2000-01-01T00:00:00Z","decision":"PASS"}`
	forged += "\n" + `{"actor":"attacker","operation_class":"rm","decision":"PASS"}`
	logged := Command(forged)

	var buf bytes.Buffer
	logger := NewWithWriter(&buf)
	logger.Log(Entry{
		Actor:          ActorID("caller"),
		ConfiguredHost: "alpha-host",
		OperationClass: "uptime",
		Decision:       "FAIL",
		Command:        logged,
	})

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected one audit line, got %d: %s", len(lines), buf.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("decode audit line: %v", err)
	}
	if decoded["command"] != logged {
		t.Fatalf("command not preserved as a JSON value: %v", decoded["command"])
	}
	if strings.Contains(logged, "\n") {
		t.Fatalf("command kept a line break: %q", logged)
	}
}

func TestTargetHostIsBoundedOneLine(t *testing.T) {
	t.Parallel()

	if got := TargetHost("127.0.0.1\nforged\u202e"); got != "127.0.0.1 forged" {
		t.Fatalf("unexpected normalized target host: %q", got)
	}
	got := TargetHost(strings.Repeat("h", 400))
	if utf8.RuneCountInString(got) != 300 {
		t.Fatalf("target host has %d characters, want 300", utf8.RuneCountInString(got))
	}
	if !strings.HasSuffix(got, " ...[truncated]") {
		t.Fatalf("shortened target host is not marked: %q", got[len(got)-20:])
	}
}
