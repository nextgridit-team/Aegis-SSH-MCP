package rules

import (
	"regexp"
	"unicode/utf8"

	"aegis-ssh-mcp/internal/command"
)

// MaxRequestCommandLength is the largest normalized command, in characters,
// for which the gateway derives a rule request pattern.  A longer command is
// refused instead of stored, so a pending request list has a fixed memory
// bound.
const MaxRequestCommandLength = 1000

// DerivedRequestRule returns the strictest allow-list pattern that admits
// only cmd's first command segment: its parsed executable and its literal
// arguments, anchored at both ends.  The pattern is built with regexp.QuoteMeta
// so every character of the normalized command is matched as text.  ok is
// false when the normalized command is longer than MaxRequestCommandLength.
func DerivedRequestRule(cmd *command.Parsed) (rule string, ok bool) {
	if cmd == nil || len(cmd.Segments) == 0 {
		return "", false
	}
	normalized := cmd.Segments[0].Normalized
	if normalized == "" || utf8.RuneCountInString(normalized) > MaxRequestCommandLength {
		return "", false
	}
	return "^" + regexp.QuoteMeta(normalized) + "$", true
}
