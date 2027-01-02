package rules

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"aegis-ssh-mcp/internal/command"
)

func writeRequestRuleProfile(t *testing.T, dir string) *Engine {
	t.Helper()

	profile := `{
  "profile_name": "request-test",
  "executable_whitelist_regex": ["^uptime$"],
  "arguments_whitelist_regex": ["^$"],
  "whitelist_regex": ["^uptime$"],
  "blacklist_regex": ["\\bforbidden\\b"]
}`
	if err := os.WriteFile(filepath.Join(dir, "request-test.json"), []byte(profile), 0o600); err != nil {
		t.Fatalf("write rule profile: %v", err)
	}
	engine, err := NewEngine(dir)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	return engine
}

func TestValidationResultMarksOnlyAllowListMissesAsRequestable(t *testing.T) {
	t.Parallel()

	engine := writeRequestRuleProfile(t, t.TempDir())

	cases := []struct {
		name        string
		command     string
		requestable bool
	}{
		{name: "executable whitelist miss", command: "printf value", requestable: true},
		{name: "arguments whitelist miss", command: "uptime extra", requestable: true},
		{name: "blacklist match", command: "forbidden", requestable: false},
		{name: "parent directory operand", command: "uptime ../x", requestable: false},
		{name: "pipeline filter refusal", command: "uptime | grep x /etc/passwd", requestable: false},
		{name: "unknown profile", command: "uptime", requestable: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			parsed, err := command.Parse(tc.command)
			if err != nil {
				t.Fatalf("parse %q: %v", tc.command, err)
			}
			profile := "request-test"
			if tc.name == "unknown profile" {
				profile = "missing-profile"
			}
			result := engine.Validate(profile, parsed)
			if result.Passed {
				t.Fatalf("expected refusal for %q", tc.command)
			}
			if result.AllowListMiss != tc.requestable {
				t.Fatalf("AllowListMiss for %q (%s) = %v, want %v (reason %q)",
					tc.command, tc.name, result.AllowListMiss, tc.requestable, result.Reason)
			}
		})
	}
}

func TestDerivedRequestRuleAdmitsOnlyTheParsedCommand(t *testing.T) {
	t.Parallel()

	parsed, err := command.Parse(`ls -l '/var/log/a b'`)
	if err != nil {
		t.Fatalf("parse command: %v", err)
	}
	rule, ok := DerivedRequestRule(parsed)
	if !ok {
		t.Fatal("derived rule was not produced for a short command")
	}
	if !strings.HasPrefix(rule, "^") || !strings.HasSuffix(rule, "$") {
		t.Fatalf("derived rule is not anchored at both ends: %q", rule)
	}
	if rule != `^ls -l '/var/log/a b'$` {
		t.Fatalf("derived rule = %q, want the literal normalized command anchored", rule)
	}

	re, err := regexp.Compile(rule)
	if err != nil {
		t.Fatalf("derived rule does not compile: %v", err)
	}
	if !re.MatchString(parsed.Segments[0].Normalized) {
		t.Fatalf("derived rule does not admit its own command %q", parsed.Segments[0].Normalized)
	}
	neighbours := []string{
		"ls",
		"ls -l",
		`ls -l '/var/log/a b' extra`,
		`ls -l '/var/log/a b'/etc/passwd`,
		"xls -l '/var/log/a b'",
		"ls -l '/var/log/a c'",
	}
	for _, neighbour := range neighbours {
		if re.MatchString(neighbour) {
			t.Fatalf("derived rule %q also admits neighbour %q", rule, neighbour)
		}
	}

	// A regex metacharacter in the command is matched as literal text.
	meta, err := command.Parse(`grep "a.b" /var/log/syslog`)
	if err != nil {
		t.Fatalf("parse metacharacter command: %v", err)
	}
	metaRule, ok := DerivedRequestRule(meta)
	if !ok {
		t.Fatal("derived rule was not produced for a metacharacter command")
	}
	metaRe, err := regexp.Compile(metaRule)
	if err != nil {
		t.Fatalf("derived metacharacter rule does not compile: %v", err)
	}
	if !metaRe.MatchString(meta.Segments[0].Normalized) {
		t.Fatalf("metacharacter rule does not admit its own command: %q", metaRule)
	}
	if metaRe.MatchString("grep axb /var/log/syslog") {
		t.Fatalf("metacharacter rule treated a literal dot as a wildcard: %q", metaRule)
	}
}

func TestDerivedRequestRuleRejectsPipedCommands(t *testing.T) {
	t.Parallel()

	for _, text := range []string{"printf x | grep y", "printf x | head -n 1"} {
		parsed, err := command.Parse(text)
		if err != nil {
			t.Fatalf("parse %q: %v", text, err)
		}
		if !parsed.HasPipes {
			t.Fatalf("fixture %q did not parse as piped", text)
		}
		if rule, ok := DerivedRequestRule(parsed); ok {
			t.Fatalf("piped command %q produced a derived rule %q", text, rule)
		}
	}
}

func TestDerivedRequestRuleRejectsEmptyAndOversizedCommands(t *testing.T) {
	t.Parallel()

	if _, ok := DerivedRequestRule(nil); ok {
		t.Fatal("nil command produced a rule")
	}
	if _, ok := DerivedRequestRule(&command.Parsed{}); ok {
		t.Fatal("command without segments produced a rule")
	}

	literalLimit := 1000
	if MaxRequestCommandLength != literalLimit {
		t.Fatalf("MaxRequestCommandLength = %d, want %d", MaxRequestCommandLength, literalLimit)
	}
	atLimit := "tool " + strings.Repeat("x", 1000-len("tool "))
	if _, ok := parseAndDerive(t, atLimit); !ok {
		t.Fatalf("command of %d characters was refused", literalLimit)
	}
	if _, ok := parseAndDerive(t, "tool "+strings.Repeat("x", 1001-len("tool "))); ok {
		t.Fatal("command of 1001 characters produced a rule")
	}

	// The bound applies to the normalized command text that is stored, not
	// to the raw input: quoting can make the normalized form longer.
	raw := `printf "` + strings.Repeat("a'b", 300) + `"`
	if utf8.RuneCountInString(raw) >= literalLimit {
		t.Fatalf("fixture raw command is already %d characters", utf8.RuneCountInString(raw))
	}
	parsed, err := command.Parse(raw)
	if err != nil {
		t.Fatalf("parse raw fixture: %v", err)
	}
	if utf8.RuneCountInString(parsed.Normalized) <= literalLimit {
		t.Fatalf("fixture normalized command is only %d characters", utf8.RuneCountInString(parsed.Normalized))
	}
	if rule, ok := DerivedRequestRule(parsed); ok {
		t.Fatalf("command normalizing past the limit produced rule %q", rule)
	}
}

func parseAndDerive(t *testing.T, text string) (string, bool) {
	t.Helper()
	parsed, err := command.Parse(text)
	if err != nil {
		t.Fatalf("parse %q: %v", text, err)
	}
	return DerivedRequestRule(parsed)
}
