package rules

import (
	"regexp"
	"unicode/utf8"

	"aegis-ssh-mcp/internal/command"
)

// MaxRequestCommandLength is the largest normalized command, in characters,
// for which the gateway derives a rule request pattern.  The bound applies to
// the full normalized command that is stored with the request, so a longer
// command is refused instead of stored and a pending request list has a fixed
// memory bound.
const MaxRequestCommandLength = 1000

// DerivedRequestRule returns the strictest allow-list pattern that admits
// only the parsed single-segment command: its executable and its literal
// arguments, anchored at both ends.  The pattern is built with
// regexp.QuoteMeta so every character of the normalized command is matched as
// text.  ok is false for a nil or empty command, for a piped command (a
// full-command whitelist matches only the first pipeline segment, so a rule
// derived from it would admit more than the requested command) and when the
// normalized command is longer than MaxRequestCommandLength.
func DerivedRequestRule(cmd *command.Parsed) (rule string, ok bool) {
	if cmd == nil || cmd.HasPipes || len(cmd.Segments) != 1 {
		return "", false
	}
	normalized := cmd.Normalized
	if normalized == "" || normalized != cmd.Segments[0].Normalized ||
		utf8.RuneCountInString(normalized) > MaxRequestCommandLength {
		return "", false
	}
	return "^" + regexp.QuoteMeta(normalized) + "$", true
}
