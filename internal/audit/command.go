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

// truncationSuffix marks text that was cut to fit its audit field.
const truncationSuffix = " ...[truncated]"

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

// TargetHost normalizes the caller-requested target host of a dynamic profile
// for the optional audit "target_host" field, the same way as Command and
// capped at MaxTargetHostLength characters.
func TargetHost(host string) string {
	return singleLine(host, MaxTargetHostLength)
}

// singleLine cleans text to one line and caps it at limit characters including
// the truncation marker.
func singleLine(text string, limit int) string {
	cleaned, shortened := cleanRunes(text, limit)
	if !shortened {
		return cleaned
	}
	return shorten(cleaned, limit)
}

// cleanRunes collapses every non-printable or whitespace rune to one space and
// fills up to limit runes.  shortened reports that printable text was dropped.
func cleanRunes(text string, limit int) (string, bool) {
	var b strings.Builder
	count := 0
	pendingSpace := false

	for _, r := range text {
		if isSeparator(r) {
			pendingSpace = count > 0
			continue
		}
		if pendingSpace && count < limit {
			b.WriteByte(' ')
			count++
			pendingSpace = false
		}
		if count >= limit {
			return b.String(), true
		}
		b.WriteRune(r)
		count++
	}
	return b.String(), false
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
