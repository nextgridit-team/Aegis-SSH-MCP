package ruleadmin

import (
	"fmt"
	"strings"
	"unicode"

	"aegis-ssh-mcp/internal/audit"
)

// displayText renders stored text safely for the operator's terminal.  Normal
// printable characters pass through, white space collapses to one space, and
// every rune with no visible glyph is written as a \uXXXX or \UXXXXXXXX escape:
// control characters, line breaks, Unicode format characters, the
// default-ignorable code points and blank fillers, and a combining mark with
// no base character to attach to.  A mark that follows a visible character
// stays as written, so decomposed text displays unchanged.  An invisible
// character therefore cannot disguise a command or a rule.
func displayText(text string) string {
	parts := make([]string, 0, len(text))
	pendingSpace := false
	canAttach := false
	for _, r := range text {
		if unicode.IsSpace(r) {
			pendingSpace = len(parts) > 0
			canAttach = false
			continue
		}
		if pendingSpace {
			parts = append(parts, " ")
			pendingSpace = false
		}
		mark := audit.IsAttachingMark(r)
		if audit.IsInvisibleRune(r) || (mark && !canAttach) {
			parts = append(parts, escapeRune(r))
			canAttach = false
			continue
		}
		parts = append(parts, string(r))
		canAttach = !mark
	}
	return strings.Join(parts, "")
}

// escapeRune writes r as a \uXXXX escape, or \UXXXXXXXX past the basic
// multilingual plane.
func escapeRune(r rune) string {
	if r > 0xffff {
		return fmt.Sprintf("\\U%08x", r)
	}
	return fmt.Sprintf("\\u%04x", r)
}
