package command

import "strings"

// FormatTokens rebuilds a shell-safe normalized command string from tokens,
// using the same quoting rule as Parse.  It is the inverse of the token list
// Parse returns for a single segment.
func FormatTokens(tokens []string) string {
	normalized := make([]string, len(tokens))
	for i, token := range tokens {
		normalized[i] = shellEscape(token)
	}
	return strings.Join(normalized, " ")
}
