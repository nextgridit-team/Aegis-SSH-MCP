package audit

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxCommandLength bounds the optional command text stored in an audit entry,
// including the truncation marker.
const MaxCommandLength = 2000

// MaxTargetHostLength bounds the optional target host field of a dynamic
// profile's audit entry, including the truncation marker.
const MaxTargetHostLength = 300

// MaxDerivedRuleLength bounds the derived rule text stored in a rule request
// audit entry, including the truncation marker.
const MaxDerivedRuleLength = 2048

// truncationSuffix marks text that was cut to fit its audit field.
const truncationSuffix = " ...[truncated]"

// NormalizeCommand returns command text as one line without the length
// limit: every rune that is not printable (control characters, line breaks,
// Unicode format characters and other separators) collapses to a single
// space and white space runs are normalized.
func NormalizeCommand(text string) string {
	return normalizeRunes(text)
}

// NormalizeTargetHost returns a caller-requested target host as one line
// without the length limit, using the same normalization as NormalizeCommand.
func NormalizeTargetHost(host string) string {
	return normalizeRunes(host)
}

// Command normalizes untrusted command text for the optional audit "command"
// field.  Callers apply the host's redaction patterns to the complete text
// first.  Every rune that is not printable (control characters, line breaks,
// Unicode format characters and other separators) collapses to a single space
// so the value is one line, and the result is capped at MaxCommandLength
// characters, with a marker when shortened.  Text that fits is returned with
// only that normalization.
func Command(text string) string {
	return singleLine(text, MaxCommandLength)
}

// DerivedRule normalizes the derived rule text of a rule request audit record
// to one line and caps it at MaxDerivedRuleLength characters, with a marker
// when shortened.
func DerivedRule(rule string) string {
	return singleLine(rule, MaxDerivedRuleLength)
}

// TargetHost normalizes the caller-requested target host of a dynamic profile
// for the optional audit "target_host" field, the same way as Command and
// capped at MaxTargetHostLength characters.
func TargetHost(host string) string {
	return singleLine(host, MaxTargetHostLength)
}

// singleLine cleans text to one line and caps it at limit characters including
// the truncation marker.
func singleLine(text string, limit int) string {
	cleaned := normalizeRunes(text)
	if utf8.RuneCountInString(cleaned) <= limit {
		return cleaned
	}
	return shorten(cleaned, limit)
}

// normalizeRunes collapses every non-printable or whitespace rune to one
// space and trims any trailing separator.
func normalizeRunes(text string) string {
	var b strings.Builder
	pendingSpace := false

	for _, r := range text {
		if isSeparator(r) {
			pendingSpace = b.Len() > 0
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isSeparator(r rune) bool {
	return unicode.IsSpace(r) || !unicode.IsPrint(r)
}

// shorten cuts cleaned to leave room for the truncation marker and appends it.
func shorten(cleaned string, limit int) string {
	keep := limit - utf8.RuneCountInString(truncationSuffix)
	if keep < 0 {
		keep = 0
	}
	runes := []rune(cleaned)
	if len(runes) > keep {
		runes = runes[:keep]
	}
	return strings.TrimRight(string(runes), " ") + truncationSuffix
}
