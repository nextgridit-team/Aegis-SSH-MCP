// Package redact applies host-configured regex redaction patterns to text
// before it is returned to a caller or written to the audit log.
package redact

import (
	"fmt"
	"regexp"
)

// Apply applies each pattern as a regex substitution, replacing any match
// with "[REDACTED]". A pattern that does not compile returns an error and no
// text, so text is never returned without the requested redaction.
func Apply(text string, patterns []string) (string, error) {
	result := text
	for _, raw := range patterns {
		re, err := regexp.Compile(raw)
		if err != nil {
			return "", fmt.Errorf("invalid redaction pattern %q: %w", raw, err)
		}
		result = re.ReplaceAllString(result, "[REDACTED]")
	}
	return result, nil
}
