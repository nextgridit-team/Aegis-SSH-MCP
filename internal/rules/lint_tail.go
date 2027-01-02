package rules

import (
	"regexp/syntax"
	"strings"
	"unicode"
)

// argumentProbeRunes are ordinary argument characters.  A character class that
// matches every one of them is broad enough to stand in for any operand.
var argumentProbeRunes = []rune{
	'a', 'Z', '0', '-', '_', '.', '/', '=', ':', ',', '@', '%', '+', '~',
}

// metacharProbeRunes are shell syntax characters and separators.  A broad
// class matches several of them; a narrow token class matches few or none.
var metacharProbeRunes = []rune{
	';', '|', '&', '$', '`', '"', '\'', '*', '?', '<', '>', '(', ')', '\\', ' ', '\t',
}

// openArgumentTail reports whether a whitelist pattern leaves its argument
// tail open.  It parses the pattern and inspects the trailing structure, so
// different spellings of the same looseness are judged alike.
func openArgumentTail(raw string) bool {
	parsed, err := syntax.Parse(strings.TrimSpace(raw), syntax.Perl)
	if err != nil {
		return false
	}
	body := stripPatternAnchors(parsed)
	if body == nil {
		return false
	}
	if tailIsOpen(body) {
		return true
	}
	return leadingArgumentIsOpen(body)
}

// stripPatternAnchors removes the leading and trailing anchors from a parsed
// pattern and flattens the remaining top-level concatenation.
func stripPatternAnchors(parsed *syntax.Regexp) *syntax.Regexp {
	elems := concatElements(parsed)
	for len(elems) > 0 && isLeadingAnchor(elems[0]) {
		elems = elems[1:]
	}
	for len(elems) > 0 && isTrailingAnchor(elems[len(elems)-1]) {
		elems = elems[:len(elems)-1]
	}
	switch len(elems) {
	case 0:
		return nil
	case 1:
		return elems[0]
	default:
		return &syntax.Regexp{Op: syntax.OpConcat, Sub: elems}
	}
}

func concatElements(node *syntax.Regexp) []*syntax.Regexp {
	if node == nil {
		return nil
	}
	if node.Op == syntax.OpConcat {
		return node.Sub
	}
	return []*syntax.Regexp{node}
}

func isLeadingAnchor(node *syntax.Regexp) bool {
	return node.Op == syntax.OpBeginText || node.Op == syntax.OpBeginLine
}

func isTrailingAnchor(node *syntax.Regexp) bool {
	return node.Op == syntax.OpEndText || node.Op == syntax.OpEndLine
}

func unwrapGroup(node *syntax.Regexp) *syntax.Regexp {
	for node != nil && node.Op == syntax.OpCapture && len(node.Sub) == 1 {
		node = node.Sub[0]
	}
	return node
}

func isQuantifier(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		return true
	default:
		return false
	}
}

func isUnboundedQuantifier(node *syntax.Regexp) bool {
	switch node.Op {
	case syntax.OpStar, syntax.OpPlus:
		return true
	case syntax.OpRepeat:
		return node.Max < 0
	default:
		return false
	}
}

// tailIsOpen reports whether the expression's match can end with an open
// argument tail: an unbounded permissive run, an optional group that ends in
// one, or a repeated operand group.  Optional trailing elements are skipped so
// an open tail before them is still seen.
func tailIsOpen(node *syntax.Regexp) bool {
	node = unwrapGroup(node)
	if node == nil {
		return false
	}
	if node.Op != syntax.OpConcat {
		return nodeTailOpen(node)
	}
	for i := len(node.Sub) - 1; i >= 0; i-- {
		element := node.Sub[i]
		if nodeTailOpen(element) {
			return true
		}
		if !nodeNullable(element) {
			return false
		}
	}
	return false
}

func nodeTailOpen(node *syntax.Regexp) bool {
	node = unwrapGroup(node)
	if node == nil {
		return false
	}
	switch node.Op {
	case syntax.OpAlternate:
		return anyAlternativeOpen(node.Sub)
	case syntax.OpConcat:
		return tailIsOpen(node)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		return quantifiedTailOpen(node)
	default:
		return false
	}
}

func anyAlternativeOpen(alts []*syntax.Regexp) bool {
	for _, alt := range alts {
		if tailIsOpen(alt) {
			return true
		}
	}
	return false
}

func quantifiedTailOpen(node *syntax.Regexp) bool {
	if node.Op == syntax.OpRepeat && node.Max >= 0 {
		return false
	}
	if len(node.Sub) != 1 {
		return false
	}
	inner := unwrapGroup(node.Sub[0])
	if permissiveAtom(inner) {
		if node.Op == syntax.OpQuest {
			return false
		}
		return canMatchWhitespace(inner)
	}
	if tailIsOpen(inner) {
		return true
	}
	if node.Op == syntax.OpQuest {
		return false
	}
	return repeatedOperandGroup(inner)
}

// repeatedOperandGroup reports whether a group body is made of separator
// whitespace and an unbounded permissive operand; repeating it allows any
// number of extra operands.
func repeatedOperandGroup(body *syntax.Regexp) bool {
	elems := concatElements(unwrapGroup(body))
	if len(elems) == 0 {
		return false
	}
	foundOperand := false
	for _, element := range elems {
		node := unwrapGroup(element)
		if node == nil {
			return false
		}
		if isWhitespaceOnly(node) {
			continue
		}
		if isUnboundedQuantifier(node) && permissiveAtom(unwrapGroup(node.Sub[0])) {
			foundOperand = true
			continue
		}
		return false
	}
	return foundOperand
}

// leadingArgumentIsOpen reports whether the first argument position after the
// program name accepts an unbounded permissive run, including a single-token
// run such as a non-whitespace class that cannot span arguments by itself.
func leadingArgumentIsOpen(body *syntax.Regexp) bool {
	elems := concatElements(body)
	for i, element := range elems {
		node := unwrapGroup(element)
		if node == nil {
			continue
		}
		if isWhitespaceOnly(node) {
			return startsWithPermissiveRun(elems[i+1:])
		}
		if node.Op == syntax.OpLiteral {
			if literalEndsWithWhitespace(node.Rune) {
				return startsWithPermissiveRun(elems[i+1:])
			}
			continue
		}
		if startsWithPermissiveRun(elems[i:]) {
			return true
		}
	}
	return false
}

func literalEndsWithWhitespace(runes []rune) bool {
	return len(runes) > 0 && unicode.IsSpace(runes[len(runes)-1])
}

func startsWithPermissiveRun(elems []*syntax.Regexp) bool {
	if len(elems) == 0 {
		return false
	}
	first := unwrapGroup(elems[0])
	if first == nil || !isQuantifier(first) {
		return false
	}
	if isUnboundedQuantifier(first) && permissiveAtom(unwrapGroup(first.Sub[0])) {
		return restNullable(elems[1:])
	}
	return groupStartsOpenArgument(unwrapGroup(first.Sub[0]))
}

func restNullable(elems []*syntax.Regexp) bool {
	for _, element := range elems {
		if !nodeNullable(element) {
			return false
		}
	}
	return true
}

func groupStartsOpenArgument(body *syntax.Regexp) bool {
	elems := concatElements(unwrapGroup(body))
	if len(elems) == 0 {
		return false
	}
	if isWhitespaceOnly(elems[0]) {
		return startsWithPermissiveRun(elems[1:])
	}
	if first := unwrapGroup(elems[0]); first != nil && first.Op == syntax.OpLiteral &&
		literalEndsWithWhitespace(first.Rune) {
		return startsWithPermissiveRun(elems[1:])
	}
	return startsWithPermissiveRun(elems)
}

func permissiveAtom(node *syntax.Regexp) bool {
	node = unwrapGroup(node)
	if node == nil {
		return false
	}
	switch node.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpCharClass:
		return charClassIsPermissive(node.Rune)
	default:
		return false
	}
}

func charClassIsPermissive(ranges []rune) bool {
	for _, r := range argumentProbeRunes {
		if !charClassMatches(ranges, r) {
			return false
		}
	}
	matched := 0
	for _, r := range metacharProbeRunes {
		if charClassMatches(ranges, r) {
			matched++
		}
	}
	return matched >= 4
}

func canMatchWhitespace(node *syntax.Regexp) bool {
	node = unwrapGroup(node)
	if node == nil {
		return false
	}
	switch node.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpCharClass:
		for _, r := range []rune{' ', '\t', '\n'} {
			if charClassMatches(node.Rune, r) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func charClassMatches(ranges []rune, target rune) bool {
	for i := 0; i+1 < len(ranges); i += 2 {
		if target >= ranges[i] && target <= ranges[i+1] {
			return true
		}
	}
	return false
}

func isWhitespaceOnly(node *syntax.Regexp) bool {
	node = unwrapGroup(node)
	if node == nil {
		return false
	}
	switch node.Op {
	case syntax.OpLiteral:
		return runesAllWhitespace(node.Rune)
	case syntax.OpCharClass:
		return rangesAreWhitespace(node.Rune)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		return len(node.Sub) == 1 && isWhitespaceOnly(node.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		return subexpressionsWhitespaceOnly(node.Sub)
	default:
		return false
	}
}

func runesAllWhitespace(runes []rune) bool {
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

func rangesAreWhitespace(ranges []rune) bool {
	if len(ranges) == 0 {
		return false
	}
	for i := 0; i+1 < len(ranges); i += 2 {
		if ranges[i+1]-ranges[i] > 64 {
			return false
		}
		for r := ranges[i]; r <= ranges[i+1]; r++ {
			if !unicode.IsSpace(r) {
				return false
			}
		}
	}
	return true
}

func subexpressionsWhitespaceOnly(subs []*syntax.Regexp) bool {
	if len(subs) == 0 {
		return false
	}
	for _, sub := range subs {
		if !isWhitespaceOnly(sub) {
			return false
		}
	}
	return true
}

func nodeNullable(node *syntax.Regexp) bool {
	node = unwrapGroup(node)
	if node == nil {
		return false
	}
	if isAlwaysNullableOp(node.Op) {
		return true
	}
	switch node.Op {
	case syntax.OpLiteral:
		return len(node.Rune) == 0
	case syntax.OpQuest, syntax.OpStar:
		return true
	case syntax.OpPlus, syntax.OpRepeat:
		return repeatedNodeNullable(node)
	case syntax.OpConcat:
		return allNullable(node.Sub)
	case syntax.OpAlternate:
		return anyNullable(node.Sub)
	default:
		return false
	}
}

func isAlwaysNullableOp(op syntax.Op) bool {
	switch op {
	case syntax.OpEmptyMatch, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpBeginLine, syntax.OpEndLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	default:
		return false
	}
}

func repeatedNodeNullable(node *syntax.Regexp) bool {
	if node.Op == syntax.OpRepeat && node.Min == 0 {
		return true
	}
	return len(node.Sub) == 1 && nodeNullable(node.Sub[0])
}

func allNullable(subs []*syntax.Regexp) bool {
	for _, sub := range subs {
		if !nodeNullable(sub) {
			return false
		}
	}
	return true
}

func anyNullable(subs []*syntax.Regexp) bool {
	for _, sub := range subs {
		if nodeNullable(sub) {
			return true
		}
	}
	return false
}
