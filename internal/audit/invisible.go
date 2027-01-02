package audit

import "unicode"

// invisibleRanges lists code points that render with no visible glyph and
// therefore must not satisfy a requirement for a visible character or remain
// in the recorded agent reason.  It holds the Unicode 17.0.0
// Default_Ignorable_Code_Point ranges (format characters, variation selectors,
// joiners and the Hangul fillers) plus printable characters whose glyph is a
// blank cell.
var invisibleRanges = [][2]rune{
	{0x00AD, 0x00AD},   // soft hyphen
	{0x034F, 0x034F},   // combining grapheme joiner
	{0x061C, 0x061C},   // arabic letter mark
	{0x115F, 0x1160},   // hangul choseong and jungseong fillers
	{0x17B4, 0x17B5},   // khmer vowel inherent aq and aa
	{0x180B, 0x180F},   // mongolian free variation selectors and vowel separator
	{0x200B, 0x200F},   // zero width space through right-to-left mark
	{0x202A, 0x202E},   // bidi embeddings and overrides
	{0x2060, 0x206F},   // word joiner through nominal digit shapes
	{0x2800, 0x2800},   // braille pattern blank
	{0x3164, 0x3164},   // hangul filler
	{0xFE00, 0xFE0F},   // variation selectors
	{0xFEFF, 0xFEFF},   // zero width no-break space
	{0xFFA0, 0xFFA0},   // halfwidth hangul filler
	{0xFFF0, 0xFFF8},   // reserved default-ignorable code points
	{0x13441, 0x13442}, // egyptian hieroglyph full and half blank
	{0x1BCA0, 0x1BCA3}, // shorthand format controls
	{0x1D159, 0x1D159}, // musical symbol null notehead
	{0x1D173, 0x1D17A}, // musical symbol format controls
	{0xE0000, 0xE0FFF}, // tags, variation selectors supplement and reserved
}

// IsInvisibleRune reports whether r has no visible glyph: white space, a rune
// that is not printable, or a default-ignorable code point or blank filler in
// invisibleRanges.  An escaper that renders stored text for a terminal must
// escape every rune this reports, or an invisible rune passes through raw.
func IsInvisibleRune(r rune) bool {
	if unicode.IsSpace(r) || !unicode.IsPrint(r) {
		return true
	}
	for _, span := range invisibleRanges {
		if r >= span[0] && r <= span[1] {
			return true
		}
	}
	return false
}

// IsAttachingMark reports whether r is a combining mark that is only visible
// attached to a preceding base character.
func IsAttachingMark(r rune) bool {
	return unicode.IsMark(r)
}
