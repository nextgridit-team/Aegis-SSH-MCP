package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"aegis-ssh-mcp/internal/command"
)

// MaxRequestRuleLength bounds an operator-approved rule pattern in characters.
// It matches the largest text a stored rule request may carry.
const MaxRequestRuleLength = 4096

// ErrRuleAlreadyPresent is returned when the pattern an operator approves is
// already listed in the profile's whitelist_regex.
var ErrRuleAlreadyPresent = errors.New("rule is already present in the profile")

// ValidateRulePattern checks that pattern is a usable full-command allow-list
// entry: non-empty, one line, at most MaxRequestRuleLength characters, anchored
// with ^ at the start and an unescaped $ at the end, and a valid Go regular
// expression.
func ValidateRulePattern(pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return errors.New("rule pattern must not be empty")
	}
	if strings.ContainsAny(pattern, "\r\n") {
		return errors.New("rule pattern must be a single line")
	}
	if utf8.RuneCountInString(pattern) > MaxRequestRuleLength {
		return fmt.Errorf("rule pattern is longer than %d characters", MaxRequestRuleLength)
	}
	if !strings.HasPrefix(pattern, "^") {
		return errors.New("rule pattern must start with ^")
	}
	if !endsWithUnescapedDollar(pattern) {
		return errors.New("rule pattern must end with an unescaped $")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("rule pattern is not a valid regular expression: %w", err)
	}
	return nil
}

// endsWithUnescapedDollar reports whether pattern ends with a $ anchor rather
// than a literal dollar escaped by a backslash.  An even number of backslashes
// before the final $ leaves the anchor unescaped.
func endsWithUnescapedDollar(pattern string) bool {
	if !strings.HasSuffix(pattern, "$") {
		return false
	}
	backslashes := 0
	for i := len(pattern) - 2; i >= 0 && pattern[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 == 0
}

// ProfileFileForProfile scans rulesDir for the .json rule file whose
// profile_name is profileName and returns its path and loaded profile.
func ProfileFileForProfile(rulesDir, profileName string) (string, *Profile, error) {
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return "", nil, fmt.Errorf("reading rules directory %s: %w", rulesDir, err)
	}

	var firstLoadErr error
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(rulesDir, entry.Name())
		profile, err := loadProfile(path)
		if err != nil {
			if firstLoadErr == nil {
				firstLoadErr = err
			}
			continue
		}
		if profile.ProfileName == profileName {
			return path, profile, nil
		}
	}
	if firstLoadErr != nil {
		return "", nil, fmt.Errorf(
			"rule profile %q was not found in %s and a rule file failed to load: %w",
			profileName, rulesDir, firstLoadErr,
		)
	}
	return "", nil, fmt.Errorf("rule profile %q was not found in %s", profileName, rulesDir)
}

// PrepareProfileWithRule returns new content for the profile file at
// profilePath with pattern appended to its whitelist_regex array, and the
// compiled candidate profile.  The pattern and the whole updated rule
// directory are checked through the same strict loader an Engine uses, so a
// pattern that does not parse or is not anchored at both ends is refused and
// the rules directory would still reload cleanly.  The input data is not
// changed.
func PrepareProfileWithRule(rulesDir, profilePath string, data []byte, pattern string) ([]byte, *Profile, error) {
	if err := ValidateRulePattern(pattern); err != nil {
		return nil, nil, err
	}
	current, err := parseProfileData(data, profilePath)
	if err != nil {
		return nil, nil, err
	}
	for _, existing := range current.WhitelistRegex {
		if existing == pattern {
			return nil, nil, fmt.Errorf("profile %q: %w", current.ProfileName, ErrRuleAlreadyPresent)
		}
	}

	updated, err := appendWhitelistPattern(data, pattern)
	if err != nil {
		return nil, nil, fmt.Errorf("updating profile %s: %w", profilePath, err)
	}
	candidate, err := parseProfileData(updated, profilePath)
	if err != nil {
		return nil, nil, fmt.Errorf("updated profile %s does not load: %w", profilePath, err)
	}
	if err := validateRulesDirWith(rulesDir, profilePath, updated); err != nil {
		return nil, nil, err
	}
	return updated, candidate, nil
}

// parseProfileData decodes and validates one rule profile document using the
// same strict checks loadProfile applies to a file on disk.
func parseProfileData(data []byte, label string) (*Profile, error) {
	p, err := decodeProfile(data)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", label, err)
	}
	if strings.TrimSpace(p.ProfileName) == "" {
		return nil, fmt.Errorf("rules file %s missing required field: profile_name", label)
	}
	if err := compileProfilePatterns(&p, label); err != nil {
		return nil, err
	}
	if !p.hasWhitelist() && !p.AllowAllCommands {
		return nil, fmt.Errorf(
			"rules file %s defines no whitelist patterns; add whitelist_regex, executable_whitelist_regex or arguments_whitelist_regex, or set allow_all_commands to true to allow every command that no blacklist matches",
			label,
		)
	}
	return &p, nil
}

// compileProfilePatterns compiles every pattern list of a profile.
func compileProfilePatterns(p *Profile, label string) error {
	var err error
	if p.compiledWhitelist, err = compilePatterns(p.WhitelistRegex, "whitelist", label); err != nil {
		return err
	}
	if p.compiledBlacklist, err = compilePatterns(p.BlacklistRegex, "blacklist", label); err != nil {
		return err
	}
	if p.compiledExecutableWhitelist, err = compilePatterns(p.ExecutableWhitelistRegex, "executable whitelist", label); err != nil {
		return err
	}
	if p.compiledExecutableBlacklist, err = compilePatterns(p.ExecutableBlacklistRegex, "executable blacklist", label); err != nil {
		return err
	}
	if p.compiledArgumentsWhitelist, err = compilePatterns(p.ArgumentsWhitelistRegex, "arguments whitelist", label); err != nil {
		return err
	}
	p.compiledArgumentsBlacklist, err = compilePatterns(p.ArgumentsBlacklistRegex, "arguments blacklist", label)
	return err
}

// validateRulesDirWith loads every .json rule file in rulesDir through the
// same validation an Engine reload uses, substituting overrideData for
// overridePath, and reports a duplicate profile name.
func validateRulesDirWith(rulesDir, overridePath string, overrideData []byte) error {
	entries, err := os.ReadDir(rulesDir)
	if err != nil {
		return fmt.Errorf("reading rules directory %s: %w", rulesDir, err)
	}

	seen := make(map[string]string)
	foundOverride := false
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(rulesDir, entry.Name())
		data := overrideData
		if filepath.Clean(path) != filepath.Clean(overridePath) {
			//nolint:gosec // reading rule profile files from the operator's rules directory
			data, err = os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("reading %s: %w", path, err)
			}
		} else {
			foundOverride = true
		}
		profile, err := parseProfileData(data, path)
		if err != nil {
			return fmt.Errorf("rules directory would not reload: %w", err)
		}
		if previous, exists := seen[profile.ProfileName]; exists {
			return fmt.Errorf(
				"rules directory would not reload: duplicate rule profile %q in %s and %s",
				profile.ProfileName, previous, path,
			)
		}
		seen[profile.ProfileName] = path
	}
	if !foundOverride {
		return fmt.Errorf("rules directory %s does not contain %s", rulesDir, overridePath)
	}
	return nil
}

// ValidateWithProfile runs the same checks Engine.Validate runs against the
// given loaded profile.
func ValidateWithProfile(profileName string, profile *Profile, cmd *command.Parsed) ValidationResult {
	if result := validatePathOperands(cmd); !result.Passed {
		return result
	}

	first := commandView{
		Executable:     cmd.Executable,
		NormalizedArgs: cmd.NormalizedArgs,
		Normalized:     cmd.Segments[0].Normalized,
	}
	firstResult := validateProfileCommand(profileName, profile, first, "")
	if !firstResult.Passed {
		return firstResult
	}

	for i := 1; i < len(cmd.Segments); i++ {
		if result := validatePipelineFilterSegment(cmd.Segments[i], i+1); !result.Passed {
			result.ExecutableWhitelisted = firstResult.ExecutableWhitelisted
			return result
		}
	}
	return ValidationResult{
		Passed:                true,
		Reason:                "OK",
		ExecutableWhitelisted: firstResult.ExecutableWhitelisted,
	}
}

// jsonValueSpan locates a top-level JSON member value inside the document.
type jsonValueSpan struct {
	start int64
	end   int64
	raw   []byte
	found bool
}

// findWhitelistValue scans the top-level object for the whitelist_regex member
// and returns the byte span of its value.  The document must already have
// passed the strict profile decode.
func findWhitelistValue(data []byte) (jsonValueSpan, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := expectObjectStart(dec); err != nil {
		return jsonValueSpan{}, err
	}
	for dec.More() {
		key, raw, err := nextTopLevelMember(dec)
		if err != nil {
			return jsonValueSpan{}, err
		}
		if key == "whitelist_regex" {
			return whitelistSpan(dec, data, raw)
		}
	}
	return jsonValueSpan{}, nil
}

func expectObjectStart(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errors.New("profile document is not a JSON object")
	}
	return nil
}

func nextTopLevelMember(dec *json.Decoder) (string, json.RawMessage, error) {
	keyTok, err := dec.Token()
	if err != nil {
		return "", nil, err
	}
	key, ok := keyTok.(string)
	if !ok {
		return "", nil, errors.New("profile document has a non-string key")
	}
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return "", nil, err
	}
	return key, raw, nil
}

func whitelistSpan(dec *json.Decoder, data []byte, raw json.RawMessage) (jsonValueSpan, error) {
	end := dec.InputOffset()
	start := end - int64(len(raw))
	if start < 0 || end > int64(len(data)) {
		return jsonValueSpan{}, errors.New("profile document value offset is out of range")
	}
	return jsonValueSpan{start: start, end: end, raw: raw, found: true}, nil
}

// appendWhitelistPattern returns a copy of data with pattern added to the
// top-level whitelist_regex array.  Every byte outside that array stays as it
// was.
func appendWhitelistPattern(data []byte, pattern string) ([]byte, error) {
	quoted, err := jsonQuotePattern(pattern)
	if err != nil {
		return nil, err
	}
	span, err := findWhitelistValue(data)
	if err != nil {
		return nil, err
	}
	if !span.found {
		return insertWhitelistKey(data, quoted)
	}
	updated, err := appendToJSONArray(span.raw, quoted, lineIndentAt(data, span.start))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(data)+len(updated)-len(span.raw))
	out = append(out, data[:span.start]...)
	out = append(out, updated...)
	out = append(out, data[span.end:]...)
	return out, nil
}

// jsonQuotePattern encodes pattern as a JSON string without HTML escaping.
func jsonQuotePattern(pattern string) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(pattern); err != nil {
		return "", fmt.Errorf("encoding rule pattern: %w", err)
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// lineIndentAt returns the leading white space of the line holding offset.
func lineIndentAt(data []byte, offset int64) string {
	if offset > int64(len(data)) {
		offset = int64(len(data))
	}
	start := int64(bytes.LastIndexByte(data[:offset], '\n')) + 1
	end := start
	for end < int64(len(data)) && (data[end] == ' ' || data[end] == '\t') {
		end++
	}
	return string(data[start:end])
}

// appendToJSONArray returns raw, which must be a JSON array, with quoted
// appended as one more element.  Multiline arrays keep their layout and detect
// the element and closing indentation from the existing text.
func appendToJSONArray(raw []byte, quoted, keyIndent string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
		return nil, errors.New("whitelist_regex is not a JSON array")
	}
	inner := bytes.TrimSpace(trimmed[1 : len(trimmed)-1])
	if len(inner) == 0 {
		return appendToEmptyArray(trimmed, quoted, keyIndent), nil
	}
	closeIdx := len(trimmed) - 1
	if !bytes.Contains(trimmed, []byte("\n")) {
		out := append([]byte{}, bytes.TrimRight(trimmed[:closeIdx], " \t")...)
		out = append(out, ',')
		out = append(out, quoted...)
		out = append(out, ']')
		return out, nil
	}

	before := trimmed[:closeIdx]
	insertAt := len(bytes.TrimRight(before, " \t\r\n"))
	elemIndent := lastElementIndent(trimmed, insertAt, keyIndent)
	out := make([]byte, 0, len(trimmed)+len(quoted)+len(elemIndent)+4)
	out = append(out, before[:insertAt]...)
	out = append(out, ',', '\n')
	out = append(out, elemIndent...)
	out = append(out, quoted...)
	out = append(out, before[insertAt:]...)
	out = append(out, ']')
	return out, nil
}

func appendToEmptyArray(trimmed []byte, quoted, keyIndent string) []byte {
	if !bytes.Contains(trimmed, []byte("\n")) {
		return []byte("[" + quoted + "]")
	}
	out := make([]byte, 0, len(quoted)+len(keyIndent)+8)
	out = append(out, '[', '\n')
	out = append(out, keyIndent...)
	out = append(out, "  "...)
	out = append(out, quoted...)
	out = append(out, '\n')
	out = append(out, keyIndent...)
	out = append(out, ']')
	return out
}

// lastElementIndent reads the indentation of the line that ends the array's
// last element, falling back to two spaces past the key indentation.
func lastElementIndent(trimmed []byte, insertAt int, keyIndent string) string {
	lineStart := bytes.LastIndexByte(trimmed[:insertAt], '\n') + 1
	indent := trimmed[lineStart:insertAt]
	for _, ch := range indent {
		if ch != ' ' && ch != '\t' {
			return keyIndent + "  "
		}
	}
	if len(indent) == 0 {
		return keyIndent + "  "
	}
	return string(indent)
}

// insertWhitelistKey adds a whitelist_regex array holding quoted to a profile
// document that has no whitelist_regex member yet.
func insertWhitelistKey(data []byte, quoted string) ([]byte, error) {
	trimmedEnd := len(bytes.TrimRight(data, " \t\r\n"))
	if trimmedEnd == 0 || data[trimmedEnd-1] != '}' {
		return nil, errors.New("profile document does not end with a JSON object")
	}
	closeBrace := trimmedEnd - 1
	keyIndent := topLevelIndent(data[:closeBrace])
	block := "\"whitelist_regex\": [\n" + keyIndent + "  " + quoted + "\n" + keyIndent + "]"

	bodyEnd := len(bytes.TrimRight(data[:closeBrace], " \t\r\n"))
	out := append([]byte{}, data[:bodyEnd]...)
	if bodyEnd > 0 && data[bodyEnd-1] == '{' {
		out = append(out, '\n')
	} else {
		out = append(out, ',', '\n')
	}
	out = append(out, keyIndent...)
	out = append(out, block...)
	out = append(out, '\n')
	out = append(out, data[closeBrace:]...)
	return out, nil
}

// topLevelIndent returns the indentation of the first top-level member line,
// or two spaces when the document has no member lines to read it from.
func topLevelIndent(data []byte) string {
	firstBrace := bytes.IndexByte(data, '{')
	if firstBrace < 0 {
		return "  "
	}
	for pos := firstBrace + 1; pos < len(data); {
		lineEnd := bytes.IndexByte(data[pos:], '\n')
		if lineEnd < 0 {
			return "  "
		}
		line := data[pos : pos+lineEnd]
		trimmed := bytes.TrimLeft(line, " \t")
		if len(trimmed) > 0 && trimmed[0] == '"' {
			return string(line[:len(line)-len(trimmed)])
		}
		pos += lineEnd + 1
	}
	return "  "
}
