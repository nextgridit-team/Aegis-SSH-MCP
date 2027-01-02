package rules

import (
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode"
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
		} else if j+1 < len(s) && s[j] == '[' && isBracketClassKind(s[j+1]) {
			j = skipBracketClassMember(s, j)
			continue
		}
		j++
	}
	if j >= len(s) {
		return len(s)
	}
	return j
}

func isBracketClassKind(b byte) bool {
	return b == ':' || b == '.' || b == '='
}

// skipBracketClassMember returns the index just past a POSIX bracket-class
// member such as [:space:] that starts at start, or len(s) when it is
// unterminated.
func skipBracketClassMember(s string, start int) int {
	kind := s[start+1]
	for j := start + 2; j+1 < len(s); j++ {
		if s[j] == kind && s[j+1] == ']' {
			return j + 2
		}
	}
	return len(s)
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
			i = consumedEscapeEnd(s, i)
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

// consumedEscapeEnd returns the index after the escape atom that starts at
// the backslash at i, reading hex and octal escapes as a single atom.
func consumedEscapeEnd(s string, i int) int {
	j := i + 2
	if i+1 >= len(s) {
		return len(s)
	}
	switch s[i+1] {
	case 'x':
		return consumedHexEscapeEnd(s, j)
	case '0', '1', '2', '3', '4', '5', '6', '7':
		for n := 0; n < 2 && j < len(s) && isOctalDigit(s[j]); n++ {
			j++
		}
	}
	return j
}

func consumedHexEscapeEnd(s string, j int) int {
	if j < len(s) && s[j] == '{' {
		if closeOffset := strings.IndexByte(s[j:], '}'); closeOffset > 0 {
			return j + closeOffset + 1
		}
		return len(s)
	}
	for n := 0; n < 2 && j < len(s) && isHexDigit(s[j]); n++ {
		j++
	}
	return j
}

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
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
	re, err := regexp.Compile("^" + base + "$")
	if err != nil {
		return false
	}
	if !re.MatchString(" ") && !re.MatchString("\t") {
		return false
	}
	for _, r := range argumentProbeRunes {
		if re.MatchString(string(r)) {
			return false
		}
	}
	return true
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
// token names.  The pattern is parsed, so escapes, character classes, groups,
// inline flags and letter case are read as the name they spell.  An absolute
// path contributes its final segment.
func leadingPrograms(raw string) []string {
	parsed, err := syntax.Parse(strings.TrimSpace(raw), syntax.Perl)
	if err != nil {
		return nil
	}
	prefixes := []string{""}
	for _, element := range programElements(parsed) {
		switch {
		case isBeginAnchor(element.Op):
			continue
		case isEndAnchor(element.Op):
			return reducedProgramNames(prefixes)
		case whitespaceOnlyExpression(element):
			if !programStarted(prefixes) {
				continue
			}
			return reducedProgramNames(prefixes)
		}
		extensions, stop := programTokenExtensions(element)
		if len(extensions) == 0 {
			return reducedProgramNames(prefixes)
		}
		prefixes = combineProgramPrefixes(prefixes, extensions)
		if stop {
			return reducedProgramNames(prefixes)
		}
	}
	return reducedProgramNames(prefixes)
}

// programElements returns the top-level elements of a parsed pattern.
func programElements(parsed *syntax.Regexp) []*syntax.Regexp {
	if parsed.Op == syntax.OpConcat {
		return parsed.Sub
	}
	return []*syntax.Regexp{parsed}
}

func isBeginAnchor(op syntax.Op) bool {
	switch op {
	case syntax.OpBeginText, syntax.OpBeginLine, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary, syntax.OpEmptyMatch:
		return true
	default:
		return false
	}
}

func isEndAnchor(op syntax.Op) bool {
	return op == syntax.OpEndText || op == syntax.OpEndLine
}

func programStarted(prefixes []string) bool {
	for _, prefix := range prefixes {
		if prefix != "" {
			return true
		}
	}
	return false
}

// programTokenExtensions returns the path-text additions node can make to a
// program token, and whether the token cannot continue after it.
func programTokenExtensions(node *syntax.Regexp) ([]string, bool) {
	switch node.Op {
	case syntax.OpCapture:
		if len(node.Sub) != 1 {
			return nil, false
		}
		return programTokenExtensions(node.Sub[0])
	case syntax.OpLiteral:
		return literalTokenExtensions(node)
	case syntax.OpCharClass:
		return classTokenExtensions(node)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []string{programNameWildcard}, false
	case syntax.OpAlternate:
		return alternateTokenExtensions(node.Sub)
	case syntax.OpQuest:
		return optionalTokenExtensions(node.Sub)
	case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		return repeatedTokenExtensions(node)
	case syntax.OpConcat:
		return concatTokenExtensions(node.Sub)
	default:
		return nil, false
	}
}

// isProgramPathRune reports whether r can be part of a program token written
// as an absolute path.
func isProgramPathRune(r rune) bool {
	return r == '/' || isProgramNameRune(r)
}

func literalTokenExtensions(node *syntax.Regexp) ([]string, bool) {
	runes := node.Rune
	if node.Flags&syntax.FoldCase != 0 {
		runes = []rune(strings.ToLower(string(runes)))
	}
	end := 0
	for end < len(runes) && isProgramPathRune(runes[end]) {
		end++
	}
	if end == 0 {
		return nil, false
	}
	return []string{regexp.QuoteMeta(string(runes[:end]))}, end < len(runes)
}

// programNameWildcard matches one program-name rune in a candidate name.
// Literal dots are quoted, so the wildcard cannot be mistaken for one.
const programNameWildcard = "."

// programTokenRuneChoices are the canonical lower-case runes a program token
// can hold: letters, digits, the punctuation program names use and the path
// separator.
const programTokenRuneChoices = "abcdefghijklmnopqrstuvwxyz0123456789._-/"

// classTokenExtensions returns the addition a character class can make to a
// program token.  Every program-name rune the class accepts is read, so a
// class that spells several letters stands in for an alternation of them.
func classTokenExtensions(node *syntax.Regexp) ([]string, bool) {
	choices := classProgramRunes(node.Rune)
	if len(choices) == 0 {
		return nil, false
	}
	if len(choices) == 1 {
		return []string{regexp.QuoteMeta(string(choices[0]))}, false
	}
	parts := make([]string, 0, len(choices))
	for _, choice := range choices {
		parts = append(parts, regexp.QuoteMeta(string(choice)))
	}
	return []string{"(?:" + strings.Join(parts, "|") + ")"}, false
}

func classProgramRunes(ranges []rune) []rune {
	var choices []rune
	for _, target := range programTokenRuneChoices {
		if classCanFoldTo(ranges, target) {
			choices = append(choices, target)
		}
	}
	return choices
}

func classCanFoldTo(ranges []rune, target rune) bool {
	if charClassMatches(ranges, target) {
		return true
	}
	if target >= 'a' && target <= 'z' {
		return charClassMatches(ranges, target-('a'-'A'))
	}
	return false
}

// alternateTokenExtensions returns the path-text additions of the alternation
// members.  A member that cannot start a program token is skipped so the
// members that can are still read, and a member that can match the empty
// string contributes the empty extension so the names beside it are read on
// their own.
func alternateTokenExtensions(subs []*syntax.Regexp) ([]string, bool) {
	var extensions []string
	stop := false
	nullable := false
	for _, sub := range subs {
		ext, subStop := programTokenExtensions(sub)
		if nodeNullable(sub) {
			nullable = true
			extensions = append(extensions, "")
		}
		if len(ext) == 0 {
			continue
		}
		extensions = append(extensions, ext...)
		stop = stop || subStop
	}
	if len(extensions) == 0 {
		return nil, false
	}
	return extensions, stop && !nullable
}

func optionalTokenExtensions(subs []*syntax.Regexp) ([]string, bool) {
	if len(subs) != 1 {
		return nil, false
	}
	extensions, _ := programTokenExtensions(subs[0])
	return append([]string{""}, extensions...), false
}

// repeatedTokenExtensions returns the additions of a repeated group.  A
// repeated member that can match the empty string contributes the empty
// extension, so a name after the repeated group is read on its own.  A
// repeated single-rune addition is kept as one bounded expression so a
// bounded or unbounded repetition stands for that many name runes.
func repeatedTokenExtensions(node *syntax.Regexp) ([]string, bool) {
	if len(node.Sub) != 1 {
		return nil, false
	}
	extensions, stop := programTokenExtensions(node.Sub[0])
	if len(extensions) == 0 {
		return nil, false
	}
	nullable := nodeNullable(node)
	min, max := repetitionBounds(node)
	lo := min
	if nullable || lo < 1 {
		lo = 1
	}
	out := repeatedExtensionCandidates(extensions, lo, max)
	if nullable {
		out = append([]string{""}, out...)
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, stop && !nullable
}

func repetitionBounds(node *syntax.Regexp) (int, int) {
	switch node.Op {
	case syntax.OpStar:
		return 0, -1
	case syntax.OpPlus:
		return 1, -1
	default:
		return node.Min, node.Max
	}
}

func repeatedExtensionCandidates(extensions []string, lo, hi int) []string {
	nonEmpty := nonEmptyExtensions(extensions)
	if len(nonEmpty) == 0 || hi == 0 {
		return nil
	}
	if hi >= 0 && lo > hi {
		return nil
	}
	atom := groupedExtensionAlternation(nonEmpty)
	return []string{atom + repeatCountSuffix(lo, hi)}
}

func nonEmptyExtensions(extensions []string) []string {
	var out []string
	for _, extension := range extensions {
		if extension != "" {
			out = append(out, extension)
		}
	}
	return out
}

func groupedExtensionAlternation(extensions []string) string {
	if len(extensions) == 1 {
		return "(?:" + extensions[0] + ")"
	}
	return "(?:" + strings.Join(extensions, "|") + ")"
}

func repeatCountSuffix(lo, hi int) string {
	if hi < 0 {
		if lo == 1 {
			return "+"
		}
		return "{" + strconv.Itoa(lo) + ",}"
	}
	if lo == hi {
		return "{" + strconv.Itoa(lo) + "}"
	}
	return "{" + strconv.Itoa(lo) + "," + strconv.Itoa(hi) + "}"
}

func concatTokenExtensions(subs []*syntax.Regexp) ([]string, bool) {
	prefixes := []string{""}
	for _, sub := range subs {
		if isBeginAnchor(sub.Op) || isEndAnchor(sub.Op) {
			continue
		}
		if whitespaceOnlyExpression(sub) {
			if !programStarted(prefixes) {
				return nil, false
			}
			return prefixes, true
		}
		extensions, stop := programTokenExtensions(sub)
		if len(extensions) == 0 {
			if programStarted(prefixes) {
				return prefixes, true
			}
			return nil, false
		}
		prefixes = combineProgramPrefixes(prefixes, extensions)
		if stop {
			return prefixes, true
		}
	}
	return prefixes, false
}

// maxProgramCandidates bounds the cross-product growth of the candidate prefix
// set.  A single alternation's flat member list is not capped.
const maxProgramCandidates = 64

func combineProgramPrefixes(prefixes, extensions []string) []string {
	capacity := len(prefixes) * len(extensions)
	if capacity > maxProgramCandidates {
		capacity = maxProgramCandidates
	}
	out := make([]string, 0, capacity)
	bounded := len(prefixes) > 1 && len(extensions) > 1
	for _, prefix := range prefixes {
		for _, extension := range extensions {
			candidate := prefix + extension
			if !containsProgramCandidate(out, candidate) {
				out = append(out, candidate)
			}
			if bounded && len(out) >= maxProgramCandidates {
				return out
			}
		}
	}
	return out
}

func containsProgramCandidate(candidates []string, candidate string) bool {
	for _, existing := range candidates {
		if existing == candidate {
			return true
		}
	}
	return false
}

func reducedProgramNames(prefixes []string) []string {
	var names []string
	seen := make(map[string]bool, len(prefixes))
	for _, prefix := range prefixes {
		name := programNameFromPath(prefix)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return names
}

// programNameFromPath returns the lower-case final path segment of a program
// token.  Only a separator outside a grouped fragment is a path separator; a
// class fragment that includes the separator keeps the whole expression.
func programNameFromPath(token string) string {
	if slash := lastPathSeparator(token); slash >= 0 {
		token = token[slash+1:]
	}
	return strings.ToLower(token)
}

// lastPathSeparator returns the index of the last path separator that sits
// outside any grouped fragment, or -1 when the token has none.
func lastPathSeparator(token string) int {
	last := -1
	depth := 0
	for i := 0; i < len(token); i++ {
		switch token[i] {
		case '\\':
			i++
		case '[':
			i = skipClass(token, i)
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case '/':
			if depth == 0 {
				last = i
			}
		}
	}
	return last
}

func whitespaceOnlyExpression(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpLiteral:
		return allWhitespaceRunes(node.Rune)
	case syntax.OpCharClass:
		return whitespaceRuneRanges(node.Rune)
	case syntax.OpConcat, syntax.OpAlternate:
		return allWhitespaceExpressions(node.Sub)
	default:
		return len(node.Sub) == 1 && whitespaceOnlyExpression(node.Sub[0])
	}
}

func allWhitespaceRunes(runes []rune) bool {
	if len(runes) == 0 {
		return false
	}
	for _, r := range runes {
		if !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func whitespaceRuneRanges(ranges []rune) bool {
	if len(ranges) == 0 {
		return false
	}
	for i := 0; i+1 < len(ranges); i += 2 {
		if ranges[i+1]-ranges[i] > 64 || !rangeIsWhitespace(ranges[i], ranges[i+1]) {
			return false
		}
	}
	return true
}

func rangeIsWhitespace(lo, hi rune) bool {
	for r := lo; r <= hi; r++ {
		if !unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func allWhitespaceExpressions(subs []*syntax.Regexp) bool {
	if len(subs) == 0 {
		return false
	}
	for _, sub := range subs {
		if !whitespaceOnlyExpression(sub) {
			return false
		}
	}
	return true
}

// classRunScan holds the context of a scan for an open character-class run.
type classRunScan struct {
	repeated bool
	quoted   bool
}

// openClassRun reports whether the pattern body holds a broad character class
// outside a quoted literal span, repeated without a bound either by its own
// quantifier or by an enclosing group.
func openClassRun(body string) bool {
	return (classRunScan{}).scan(body)
}

func (s classRunScan) scan(body string) bool {
	for i := 0; i < len(body); {
		next, found := s.step(body, i)
		if found {
			return true
		}
		i = next
	}
	return false
}

func (s classRunScan) step(body string, i int) (int, bool) {
	switch body[i] {
	case '\\':
		return i + 2, false
	case '\'', '"':
		return s.quoteStep(body, i)
	case '[':
		return s.classStep(body, i)
	case '(':
		return s.groupStep(body, i)
	default:
		return i + 1, false
	}
}

func (s classRunScan) quoteStep(body string, i int) (int, bool) {
	if quoteIsOptional(body, i) {
		return i + 1, false
	}
	end := closingQuoteIndex(body, i)
	if end < 0 || quoteIsOptional(body, end) {
		return i + 1, false
	}
	inner := s
	inner.quoted = true
	return end + 1, inner.scan(body[i+1 : end])
}

func quoteIsOptional(body string, i int) bool {
	return optionalQuantifierAt(body, i+1) || optionalGroupedQuote(body, i)
}

func optionalQuantifierAt(body string, pos int) bool {
	if pos >= len(body) {
		return false
	}
	switch body[pos] {
	case '?', '*':
		return true
	case '{':
		rest := body[pos+1:]
		return strings.HasPrefix(rest, "0}") || strings.HasPrefix(rest, "0,")
	default:
		return false
	}
}

func optionalGroupedQuote(body string, i int) bool {
	if i+1 >= len(body) || body[i+1] != ')' || !optionalQuantifierAt(body, i+2) {
		return false
	}
	opens := enclosingGroupOpens(body, i)
	if len(opens) == 0 {
		return false
	}
	open := opens[len(opens)-1]
	if matchingParen(body, open) != i+1 {
		return false
	}
	prefix := body[open+1 : i]
	return prefix == "" || prefix == "?:" || inlineFlagGroupPrefix(prefix)
}

func inlineFlagGroupPrefix(prefix string) bool {
	if !strings.HasPrefix(prefix, "?") || !strings.HasSuffix(prefix, ":") {
		return false
	}
	for i := 1; i < len(prefix)-1; i++ {
		switch prefix[i] {
		case 'i', 'm', 's', 'U', '-':
		default:
			return false
		}
	}
	return true
}

// enclosingGroupOpens returns the open positions of the groups that enclose
// position limit, outermost first.
func enclosingGroupOpens(body string, limit int) []int {
	var opens []int
	for j := 0; j < limit && j < len(body); j++ {
		switch body[j] {
		case '\\':
			j++
		case '[':
			j = skipClass(body, j)
		case '(':
			opens = append(opens, j)
		case ')':
			if len(opens) > 0 {
				opens = opens[:len(opens)-1]
			}
		}
	}
	return opens
}

func closingQuoteIndex(body string, i int) int {
	quote := body[i]
	for j := i + 1; j < len(body); j++ {
		switch body[j] {
		case '\\':
			j++
		case '[':
			j = skipClass(body, j)
		case quote:
			return j
		}
	}
	return -1
}

func (s classRunScan) classStep(body string, i int) (int, bool) {
	end := skipClass(body, i)
	if end >= len(body) || body[end] != ']' {
		return len(body), false
	}
	class := body[i : end+1]
	repeated := s.repeated || unboundedQuantifierFollows(body[end+1:])
	if !s.quoted && repeated && classCanSplitWords(class) {
		return end + 1, true
	}
	return end + 1, false
}

func (s classRunScan) groupStep(body string, i int) (int, bool) {
	end := matchingParen(body, i)
	if end < 0 {
		return i + 1, false
	}
	inner := s
	inner.repeated = s.repeated || unboundedQuantifierFollows(body[end+1:])
	innerBody := body[i+1 : end]
	if !s.quoted && optionalQuantifierAt(body, end+1) {
		if content, ok := quotedSpanContent(innerBody); ok {
			if inner.scan(content) {
				return end + 1, true
			}
			return end + 1, false
		}
	}
	return end + 1, inner.scan(innerBody)
}

// quotedSpanContent returns the contents of a group body that is one quoted
// span, unwrapping any group that encloses the span alone.
func quotedSpanContent(inner string) (string, bool) {
	for {
		start := groupBodyStart(inner)
		if start >= len(inner) {
			return "", false
		}
		if inner[start] == '(' {
			end := matchingParen(inner, start)
			if end != len(inner)-1 {
				return "", false
			}
			inner = inner[start+1 : end]
			continue
		}
		if inner[start] != '\'' && inner[start] != '"' {
			return "", false
		}
		end := closingQuoteIndex(inner, start)
		if end != len(inner)-1 {
			return "", false
		}
		return inner[start+1 : end], true
	}
}

func groupBodyStart(inner string) int {
	if !strings.HasPrefix(inner, "?") {
		return 0
	}
	if strings.HasPrefix(inner, "?:") {
		return 2
	}
	if colon := strings.IndexByte(inner, ':'); colon > 1 && inlineFlagGroupPrefix(inner[:colon+1]) {
		return colon + 1
	}
	return 0
}

func unboundedQuantifierFollows(rest string) bool {
	if rest == "" {
		return false
	}
	if rest[0] == '*' || rest[0] == '+' {
		return true
	}
	if rest[0] != '{' {
		return false
	}
	_, ok := braceQuantifierEnd(rest, 0)
	return ok
}

// classCanSplitWords reports whether a character class can stand in for
// argument words: it accepts whitespace and at least one ordinary argument
// character.
func classCanSplitWords(class string) bool {
	re, err := regexp.Compile("^" + class + "$")
	if err != nil {
		return false
	}
	if !re.MatchString(" ") && !re.MatchString("\t") {
		return false
	}
	for _, r := range argumentProbeRunes {
		if re.MatchString(string(r)) {
			return true
		}
	}
	return false
}
