package command

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// shellUnit is one item read from a normalized command by the independent
// shell-word reader in this file. A pipe unit stands for an unquoted '|'
// pipeline separator; every other unit is a word.
type shellUnit struct {
	text string
	pipe bool
}

// readShellUnits reads text with POSIX shell quoting rules implemented
// independently of the production parser. Nothing is executed in a shell.
func readShellUnits(text string) ([]shellUnit, error) {
	var units []shellUnit
	var word strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			units = append(units, shellUnit{text: word.String()})
			word.Reset()
			inWord = false
		}
	}

	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ' ', '\t':
			flush()
		case '|':
			flush()
			units = append(units, shellUnit{pipe: true})
		case '\'':
			inWord = true
			next, err := appendSingleQuoted(&word, text, i)
			if err != nil {
				return nil, err
			}
			i = next
		case '"':
			inWord = true
			next, err := appendDoubleQuoted(&word, text, i)
			if err != nil {
				return nil, err
			}
			i = next
		case '\\':
			inWord = true
			if i+1 >= len(text) {
				return nil, fmt.Errorf("dangling backslash in %q", text)
			}
			i++
			word.WriteByte(text[i])
		default:
			inWord = true
			word.WriteByte(text[i])
		}
	}
	flush()
	return units, nil
}

func appendSingleQuoted(word *strings.Builder, text string, start int) (int, error) {
	end := strings.IndexByte(text[start+1:], '\'')
	if end < 0 {
		return 0, fmt.Errorf("unterminated single quote in %q", text)
	}
	word.WriteString(text[start+1 : start+1+end])
	return start + 1 + end, nil
}

func appendDoubleQuoted(word *strings.Builder, text string, start int) (int, error) {
	for i := start + 1; i < len(text); i++ {
		ch := text[i]
		if ch == '"' {
			return i, nil
		}
		if ch == '\\' && i+1 < len(text) && isDoubleQuotedEscapable(text[i+1]) {
			i++
			word.WriteByte(text[i])
			continue
		}
		word.WriteByte(ch)
	}
	return 0, fmt.Errorf("unterminated double quote in %q", text)
}

func isDoubleQuotedEscapable(ch byte) bool {
	return ch == '"' || ch == '\\' || ch == '$' || ch == '`'
}

// unquotedShellMetacharacters returns every shell control character and
// whitespace byte that the independent reader finds outside quotes. The only
// unquoted bytes a normalized command may hold are the plain token bytes it
// leaves bare, single spaces and pipeline separators.
func unquotedShellMetacharacters(text string) []string {
	var found []string
	for i := 0; i < len(text); {
		ch := text[i]
		switch ch {
		case '\'':
			end := strings.IndexByte(text[i+1:], '\'')
			if end < 0 {
				return append(found, "<unterminated-single-quote>")
			}
			i += end + 2
		case '"':
			next, err := skipDoubleQuoted(text, i)
			if err != nil {
				return append(found, "<unterminated-double-quote>")
			}
			i = next + 1
		default:
			r, size := utf8.DecodeRuneInString(text[i:])
			if isUnquotedNormalizedRune(r) {
				i += size
				continue
			}
			found = append(found, fmt.Sprintf("%q", r))
			i += size
		}
	}
	return found
}

func skipDoubleQuoted(text string, start int) (int, error) {
	for i := start + 1; i < len(text); i++ {
		switch text[i] {
		case '"':
			return i, nil
		case '\\':
			i++
		}
	}
	return 0, fmt.Errorf("unterminated double quote")
}

func isUnquotedNormalizedRune(r rune) bool {
	if unicode.IsControl(r) {
		return false
	}
	if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
		return true
	}
	return strings.ContainsRune("_./:=@%+,~- |", r)
}
