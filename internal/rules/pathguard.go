package rules

import (
	"strings"

	"aegis-ssh-mcp/internal/command"
)

// validatePathOperands refuses any token that names a parent directory path
// segment. Option values written as --name=value are examined as well.
func validatePathOperands(cmd *command.Parsed) ValidationResult {
	for _, token := range cmd.Tokens {
		if hasParentPathSegment(token) {
			return ValidationResult{
				Passed: false,
				Reason: "command contains a parent directory reference in an operand",
			}
		}
	}
	return ValidationResult{Passed: true, Reason: "OK"}
}

func hasParentPathSegment(token string) bool {
	for _, part := range strings.FieldsFunc(token, isPathSeparator) {
		if part == ".." {
			return true
		}
	}
	return false
}

func isPathSeparator(r rune) bool {
	return r == '/' || r == '='
}
