package rules

import (
	"regexp"
	"strings"
)

// argumentProbeRunes are ordinary argument characters.  A positive character
// class that matches every one of them is broad enough to stand in for any
// operand.
var argumentProbeRunes = []rune{
	'a', 'Z', '0', '-', '_', '.', '/', '=', ':', ',', '@', '%', '+', '~',
}

// shellSeparatorRunes are the characters that separate shell words or start
// another command.  A character class that accepts several of them is broad
// enough to permit more than a plain operand token.
var shellSeparatorRunes = []rune{
	';', '|', '&', '$', '`', '"', '\'', '*', '?', '<', '>', '(', ')', '\\',
}

// metacharProbeRunes combines whitespace and the shell separators, matching
// the broadness check for a positive character class.
var metacharProbeRunes = append([]rune{' ', '\t'}, shellSeparatorRunes...)

// trailingOpenClass reports whether the pattern body ends with an unbounded
// character-class run whose class is broad enough to accept arbitrary argument
// text.
func trailingOpenClass(body string) bool {
	class, ok := trailingUnboundedClass(body)
	if !ok {
		return false
	}
	return classIsPermissive(class)
}

// trailingUnboundedClass returns the final character class of body when it is
// followed by an unbounded quantifier.  The trailing quantifier may be lazy or
// in brace form.
func trailingUnboundedClass(body string) (string, bool) {
	s, ok := trimUnboundedQuantifier(body)
	if !ok {
		return "", false
	}
	if !strings.HasSuffix(s, "]") {
		return "", false
	}
	start := lastClassStart(s)
	if start < 0 {
		return "", false
	}
	return s[start:], true
}

func trimUnboundedQuantifier(body string) (string, bool) {
	s := body
	if hasLazySuffix(s) {
		s = s[:len(s)-1]
	}
	if s == "" {
		return "", false
	}
	switch s[len(s)-1] {
	case '*', '+':
		return s[:len(s)-1], true
	case '}':
		return trimBraceQuantifier(s)
	default:
		return "", false
	}
}

func hasLazySuffix(s string) bool {
	if len(s) < 2 || s[len(s)-1] != '?' {
		return false
	}
	switch s[len(s)-2] {
	case '*', '+', '}':
		return true
	default:
		return false
	}
}

func trimBraceQuantifier(s string) (string, bool) {
	open := strings.LastIndexByte(s, '{')
	if open < 0 {
		return "", false
	}
	quantifier := s[open+1 : len(s)-1]
	if !strings.HasSuffix(quantifier, ",") {
		return "", false
	}
	if !allDigits(quantifier[:len(quantifier)-1]) {
		return "", false
	}
	return s[:open], true
}

func allDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return len(value) > 0
}

// lastClassStart returns the index of the opening bracket of the last
// character class in s, skipping escaped bytes and any bracket inside a class.
func lastClassStart(s string) int {
	last := -1
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] != '[' {
			continue
		}
		last = i
		end := skipClass(s, i)
		if end >= len(s) || s[end] != ']' {
			return -1
		}
		i = end
	}
	return last
}

// classIsPermissive reports whether a character class is broad enough to
// stand in for arbitrary argument text.  A negated class is judged by the
// characters it still accepts, while a positive class must match every
// ordinary argument rune and several shell metacharacters.
func classIsPermissive(class string) bool {
	re, err := regexp.Compile("^" + class + "$")
	if err != nil {
		return false
	}
	if strings.HasPrefix(class, "[^") {
		return negatedClassIsPermissive(re)
	}
	return positiveClassIsPermissive(re)
}

func negatedClassIsPermissive(re *regexp.Regexp) bool {
	if re.MatchString(" ") || re.MatchString("\t") {
		return true
	}
	return countMatchedRunes(re, shellSeparatorRunes) >= 4
}

func positiveClassIsPermissive(re *regexp.Regexp) bool {
	for _, r := range argumentProbeRunes {
		if !re.MatchString(string(r)) {
			return false
		}
	}
	return countMatchedRunes(re, metacharProbeRunes) >= 4
}

func countMatchedRunes(re *regexp.Regexp, runes []rune) int {
	matched := 0
	for _, r := range runes {
		if re.MatchString(string(r)) {
			matched++
		}
	}
	return matched
}

// operandGroupTail reports whether the pattern body contains an unbounded
// repeated group of separator-and-operand tokens, written on either side of
// the separator, with only an operand-shaped tail after it.
func operandGroupTail(body string) bool {
	for i := 0; i < len(body); i++ {
		if body[i] != '(' {
			continue
		}
		closeIdx := matchingParen(body, i)
		if closeIdx < 0 {
			continue
		}
		afterQuantifier, ok := unboundedQuantifierEnd(body, closeIdx+1)
		if !ok {
			continue
		}
		if !repeatGroupShowsOperands(body[i+1 : closeIdx]) {
			continue
		}
		if operandTailRest(body[afterQuantifier:]) {
			return true
		}
	}
	return false
}

func matchingParen(s string, open int) int {
	depth := 0
	for i := open; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			i = skipClass(s, i)
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// skipClass returns the index of the closing bracket of the class that opens
// at start, or len(s) when the class is unterminated.
func skipClass(s string, start int) int {
	j := start + 1
	if j < len(s) && s[j] == '^' {
		j++
	}
	if j < len(s) && s[j] == ']' {
		j++
	}
	for j < len(s) && s[j] != ']' {
		if s[j] == '\\' {
			j++
		}
		j++
	}
	if j >= len(s) {
		return len(s)
	}
	return j
}

func unboundedQuantifierEnd(s string, i int) (int, bool) {
	if i >= len(s) {
		return 0, false
	}
	if s[i] == '*' || s[i] == '+' {
		return consumeLazy(s, i+1), true
	}
	if s[i] == '{' {
		return braceQuantifierEnd(s, i)
	}
	return 0, false
}

func consumeLazy(s string, i int) int {
	if i < len(s) && s[i] == '?' {
		return i + 1
	}
	return i
}

func braceQuantifierEnd(s string, i int) (int, bool) {
	closeOffset := strings.IndexByte(s[i:], '}')
	if closeOffset < 0 {
		return 0, false
	}
	quantifier := s[i+1 : i+closeOffset]
	if !strings.HasSuffix(quantifier, ",") {
		return 0, false
	}
	if !allDigits(quantifier[:len(quantifier)-1]) {
		return 0, false
	}
	return consumeLazy(s, i+closeOffset+1), true
}

// repeatGroupShowsOperands reports whether a repeated group body is made only
// of separator and operand tokens, with at least one of each.
func repeatGroupShowsOperands(inner string) bool {
	inner = strings.TrimPrefix(inner, "?:")
	tokens, ok := splitTokenRun(inner)
	if !ok || len(tokens) == 0 {
		return false
	}
	hasSeparator := false
	hasOperand := false
	for _, token := range tokens {
		switch {
		case isWhitespaceToken(token):
			hasSeparator = true
		case isOperandToken(token):
			hasOperand = true
		default:
			return false
		}
	}
	return hasSeparator && hasOperand
}

// operandTailRest reports whether the text after a repeated operand group is
// empty or a single operand (optionally after a separator).
func operandTailRest(rest string) bool {
	if rest == "" {
		return true
	}
	tokens, ok := splitTokenRun(rest)
	if !ok {
		return false
	}
	switch len(tokens) {
	case 1:
		return isOperandToken(tokens[0])
	case 2:
		return isWhitespaceToken(tokens[0]) && isOperandToken(tokens[1])
	default:
		return false
	}
}

// splitTokenRun splits a short regex fragment into whole atoms with their
// quantifiers, or returns false when the fragment holds anything else.
func splitTokenRun(s string) ([]string, bool) {
	var tokens []string
	for i := 0; i < len(s); {
		start := i
		switch s[i] {
		case '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			i += 2
		case '[':
			end := skipClass(s, i)
			if end >= len(s) || s[end] != ']' {
				return nil, false
			}
			i = end + 1
		case '.', ' ':
			i++
		default:
			return nil, false
		}
		i = consumeQuantifier(s, i)
		tokens = append(tokens, s[start:i])
	}
	return tokens, true
}

func consumeQuantifier(s string, i int) int {
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '*', '+', '?':
		i++
		if i < len(s) && s[i] == '?' && s[i-1] != '?' {
			i++
		}
	case '{':
		closeOffset := strings.IndexByte(s[i:], '}')
		if closeOffset > 0 {
			i += closeOffset + 1
			if i < len(s) && s[i] == '?' {
				i++
			}
		}
	}
	return i
}

func stripQuantifier(token string) string {
	end := len(token)
	if end > 0 && token[end-1] == '?' && end > 1 {
		end--
	}
	if end > 0 {
		switch token[end-1] {
		case '*', '+', '?':
			end--
		case '}':
			if open := strings.LastIndexByte(token[:end], '{'); open >= 0 {
				end = open
			}
		}
	}
	return token[:end]
}

func isWhitespaceToken(token string) bool {
	base := stripQuantifier(token)
	return base == `\s` || base == " "
}

func isOperandToken(token string) bool {
	base := stripQuantifier(token)
	switch base {
	case `\S`, `.`:
		return true
	}
	if !strings.HasPrefix(base, "[") || !strings.HasSuffix(base, "]") {
		return false
	}
	re, err := regexp.Compile("^" + base + "$")
	if err != nil {
		return false
	}
	if re.MatchString(" ") || re.MatchString("\t") {
		return false
	}
	return re.MatchString("a") || re.MatchString("-")
}

// leadingPrograms returns the program names a pattern's leading program
// token names.  An absolute path contributes its final segment, and a
// parenthesised alternation contributes the final segment of every
// alternative.
func leadingPrograms(raw string) []string {
	value := strings.TrimSpace(raw)
	value = inlineFlagPrefix.ReplaceAllString(value, "")
	value = strings.TrimPrefix(value, "^")
	end := 0
	for end < len(value) && isProgramPathByte(value[end]) {
		end++
	}
	token := value[:end]
	if end < len(value) && value[end] == '(' {
		if names, ok := alternationProgramNames(value[end:]); ok {
			return names
		}
	}
	name := programNameFromToken(token)
	if name == "" {
		return nil
	}
	return []string{name}
}

func isProgramPathByte(b byte) bool {
	return b == '/' || isProgramNameByte(b)
}

func alternationProgramNames(value string) ([]string, bool) {
	end := matchingParen(value, 0)
	if end < 0 {
		return nil, false
	}
	inner := value[1:end]
	inner = strings.TrimPrefix(inner, "?:")
	alternatives, ok := splitAlternatives(inner)
	if !ok || len(alternatives) == 0 {
		return nil, false
	}
	names := make([]string, 0, len(alternatives))
	for _, alternative := range alternatives {
		name := programNameFromToken(strings.TrimSpace(alternative))
		if name == "" {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

func splitAlternatives(inner string) ([]string, bool) {
	var out []string
	start := 0
	depth := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '\\':
			i++
		case '[':
			i = skipClass(inner, i)
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return nil, false
			}
		case '|':
			if depth == 0 {
				out = append(out, inner[start:i])
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, false
	}
	out = append(out, inner[start:])
	return out, true
}

func programNameFromToken(token string) string {
	if token == "" {
		return ""
	}
	for i := 0; i < len(token); i++ {
		if !isProgramPathByte(token[i]) {
			return ""
		}
	}
	if slash := strings.LastIndexByte(token, '/'); slash >= 0 {
		return token[slash+1:]
	}
	return token
}
