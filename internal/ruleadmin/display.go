package ruleadmin

import (
	"fmt"
	"strings"
	"unicode"
)

// displayText renders stored text safely for the operator's terminal.  Normal
// printable characters pass through, white space collapses to one space, and
// every other rune (control characters, line breaks, Unicode format
// characters and other non-printing runes) is written as a \uXXXX or \UXXXXXXXX
// escape so an invisible character cannot disguise a command or a rule.
func displayText(text string) string {
	parts := make([]string, 0, len(text))
	pendingSpace := false
	for _, r := range text {
		if unicode.IsSpace(r) {
			pendingSpace = len(parts) > 0
			continue
		}
		if pendingSpace {
			parts = append(parts, " ")
			pendingSpace = false
		}
		if !unicode.IsPrint(r) {
			if r > 0xffff {
				parts = append(parts, fmt.Sprintf("\\U%08x", r))
			} else {
				parts = append(parts, fmt.Sprintf("\\u%04x", r))
			}
			continue
		}
		parts = append(parts, string(r))
	}
	return strings.Join(parts, "")
}
