// Package redact applies host-configured regex redaction patterns to text
// before it is returned to a caller or written to the audit log.
package redact

import "regexp"

// Apply applies each pattern as a regex substitution, replacing any match
// with "[REDACTED]". Invalid patterns are skipped so a bad pattern cannot
// stop command execution; the engine logs such patterns at startup.
func Apply(text string, patterns []string) string {
	result := text
	for _, raw := range patterns {
		re, err := regexp.Compile(raw)
		if err != nil {
			continue
		}
		result = re.ReplaceAllString(result, "[REDACTED]")
	}
	return result
}
