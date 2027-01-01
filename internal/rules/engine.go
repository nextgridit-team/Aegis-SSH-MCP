// Package rules loads command rule profiles and validates parsed commands
// against the selected profile.
package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"aegis-ssh-mcp/internal/command"
	"aegis-ssh-mcp/internal/strictjson"
)

// Profile is the in-memory representation of a rules/*.json security profile.
type Profile struct {
	ProfileName              string   `json:"profile_name"`
	WhitelistRegex           []string `json:"whitelist_regex"`
	BlacklistRegex           []string `json:"blacklist_regex"`
	ExecutableWhitelistRegex []string `json:"executable_whitelist_regex"`
	ExecutableBlacklistRegex []string `json:"executable_blacklist_regex"`
	ArgumentsWhitelistRegex  []string `json:"arguments_whitelist_regex"`
	ArgumentsBlacklistRegex  []string `json:"arguments_blacklist_regex"`

	// AllowAllCommands states explicitly that a profile has no whitelist and
	// intends to allow every command that does not match a blacklist pattern.
	AllowAllCommands bool `json:"allow_all_commands"`

	// LintExceptions records accepted loose-rule findings with the reason for
	// each.  Each exception names a loose-rule identifier and a pattern that
	// exists in this profile.
	LintExceptions []LintException `json:"lint_exceptions,omitempty"`

	compiledWhitelist           []*regexp.Regexp
	compiledBlacklist           []*regexp.Regexp
	compiledExecutableWhitelist []*regexp.Regexp
	compiledExecutableBlacklist []*regexp.Regexp
	compiledArgumentsWhitelist  []*regexp.Regexp
	compiledArgumentsBlacklist  []*regexp.Regexp
}

// ValidationResult is the output of Engine.Validate.
type ValidationResult struct {
	Passed bool
	Reason string
	// ExecutableWhitelisted reports whether the command's executable matched
	// an executable allow pattern in the profile before any later check
	// failed.  A caller that records the executable in a log may record the
	// name only when this is true or Passed is true.
	ExecutableWhitelisted bool
	// AllowListMiss reports whether the refusal comes solely from the
	// command matching no allow-list entry.  A command refused by a blacklist
	// pattern, the parent-directory operand check, a pipeline filter rule or
	// an unknown profile leaves this false.  A rule request may be filed only
	// when this is true.
	AllowListMiss bool
}

type commandView struct {
	Executable     string
	NormalizedArgs string
	Normalized     string
}

// Engine loads and caches all rule profiles and validates commands against them.
type Engine struct {
	mu       sync.RWMutex
	profiles map[string]*Profile
	rulesDir string
}

// NewEngine scans rulesDir for JSON profiles, compiles their regexes, and
// returns a ready-to-use Engine.
func NewEngine(rulesDir string) (*Engine, error) {
	e := &Engine{
		profiles: make(map[string]*Profile),
		rulesDir: rulesDir,
	}
	if err := e.LoadAll(); err != nil {
		return nil, err
	}
	return e, nil
}

// LoadAll rebuilds the rules cache from disk.
func (e *Engine) LoadAll() error {
	if _, err := os.Stat(e.rulesDir); os.IsNotExist(err) {
		return fmt.Errorf("rules directory %q does not exist", e.rulesDir)
	}

	entries, err := os.ReadDir(e.rulesDir)
	if err != nil {
		return fmt.Errorf("reading rules directory %s: %w", e.rulesDir, err)
	}

	loaded := make(map[string]*Profile)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}

		path := filepath.Join(e.rulesDir, entry.Name())
		profile, err := loadProfile(path)
		if err != nil {
			return err
		}
		if _, exists := loaded[profile.ProfileName]; exists {
			return fmt.Errorf("duplicate rule profile %q", profile.ProfileName)
		}

		loaded[profile.ProfileName] = profile
		fmt.Fprintf(
			os.Stderr,
			"[AEGIS] Loaded rule profile %q (%d whitelist, %d blacklist patterns)\n",
			profile.ProfileName,
			len(profile.compiledWhitelist),
			len(profile.compiledBlacklist),
		)
	}

	e.mu.Lock()
	e.profiles = loaded
	e.mu.Unlock()

	return nil
}

func loadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	p, err := decodeProfile(data)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if strings.TrimSpace(p.ProfileName) == "" {
		return nil, fmt.Errorf("rules file %s missing required field: profile_name", path)
	}

	if p.compiledWhitelist, err = compilePatterns(p.WhitelistRegex, "whitelist", path); err != nil {
		return nil, err
	}
	if p.compiledBlacklist, err = compilePatterns(p.BlacklistRegex, "blacklist", path); err != nil {
		return nil, err
	}
	if p.compiledExecutableWhitelist, err = compilePatterns(p.ExecutableWhitelistRegex, "executable whitelist", path); err != nil {
		return nil, err
	}
	if p.compiledExecutableBlacklist, err = compilePatterns(p.ExecutableBlacklistRegex, "executable blacklist", path); err != nil {
		return nil, err
	}
	if p.compiledArgumentsWhitelist, err = compilePatterns(p.ArgumentsWhitelistRegex, "arguments whitelist", path); err != nil {
		return nil, err
	}
	if p.compiledArgumentsBlacklist, err = compilePatterns(p.ArgumentsBlacklistRegex, "arguments blacklist", path); err != nil {
		return nil, err
	}

	if !p.hasWhitelist() && !p.AllowAllCommands {
		return nil, fmt.Errorf(
			"rules file %s defines no whitelist patterns; add whitelist_regex, executable_whitelist_regex or arguments_whitelist_regex, or set allow_all_commands to true to allow every command that no blacklist matches",
			path,
		)
	}
	if err := loadLintSidecar(path, &p); err != nil {
		return nil, fmt.Errorf("rules file %s: %w", path, err)
	}
	if err := validateLintExceptions(&p); err != nil {
		return nil, fmt.Errorf("rules file %s: %w", path, err)
	}

	return &p, nil
}

func decodeProfile(data []byte) (Profile, error) {
	if err := strictjson.RejectDuplicateKeys(data); err != nil {
		return Profile{}, err
	}
	var p Profile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Profile{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Profile{}, fmt.Errorf("unexpected trailing content")
	}
	return p, nil
}

func compilePatterns(raws []string, field, path string) ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, 0, len(raws))
	for _, raw := range raws {
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("%s regex in %s must not be empty", field, path)
		}
		re, err := regexp.Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid %s regex %q in %s: %w", field, raw, path, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

func (p *Profile) hasWhitelist() bool {
	return len(p.compiledWhitelist) > 0 ||
		len(p.compiledExecutableWhitelist) > 0 ||
		len(p.compiledArgumentsWhitelist) > 0
}

// Validate runs the blacklist first, then the whitelist for the named profile.
func (e *Engine) Validate(profileName string, cmd *command.Parsed) ValidationResult {
	e.mu.RLock()
	profile, ok := e.profiles[profileName]
	e.mu.RUnlock()

	if !ok {
		return ValidationResult{
			Passed: false,
			Reason: fmt.Sprintf("unknown rule profile %q - check the rules directory", profileName),
		}
	}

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

func validateProfileCommand(profileName string, profile *Profile, cmd commandView, scope string) ValidationResult {
	label := "command"
	if scope != "" {
		label = scope
	}

	for _, re := range profile.compiledExecutableBlacklist {
		if re.MatchString(cmd.Executable) {
			return ValidationResult{
				Passed: false,
				Reason: fmt.Sprintf("%s executable matches blacklist pattern /%s/", label, re.String()),
			}
		}
	}

	for _, re := range profile.compiledArgumentsBlacklist {
		if re.MatchString(cmd.NormalizedArgs) {
			return ValidationResult{
				Passed: false,
				Reason: fmt.Sprintf("%s arguments match blacklist pattern /%s/", label, re.String()),
			}
		}
	}

	for _, re := range profile.compiledBlacklist {
		if re.MatchString(cmd.Normalized) {
			return ValidationResult{
				Passed: false,
				Reason: fmt.Sprintf("%s matches blacklist pattern /%s/", label, re.String()),
			}
		}
	}

	executableWhitelisted := false
	if len(profile.compiledExecutableWhitelist) > 0 {
		for _, re := range profile.compiledExecutableWhitelist {
			if re.MatchString(cmd.Executable) {
				executableWhitelisted = true
				break
			}
		}
		if !executableWhitelisted {
			return ValidationResult{
				Passed:        false,
				Reason:        label + " executable does not match any whitelist pattern in profile " + profileName,
				AllowListMiss: true,
			}
		}
	}

	if len(profile.compiledArgumentsWhitelist) > 0 {
		matched := false
		for _, re := range profile.compiledArgumentsWhitelist {
			if re.MatchString(cmd.NormalizedArgs) {
				matched = true
				break
			}
		}
		if !matched {
			return ValidationResult{
				Passed:                false,
				Reason:                label + " arguments do not match any whitelist pattern in profile " + profileName,
				ExecutableWhitelisted: executableWhitelisted,
				AllowListMiss:         true,
			}
		}
	}

	if len(profile.compiledWhitelist) > 0 {
		matched := false
		for _, re := range profile.compiledWhitelist {
			if re.MatchString(cmd.Normalized) {
				matched = true
				break
			}
		}
		if !matched {
			return ValidationResult{
				Passed:                false,
				Reason:                label + " does not match any whitelist pattern in profile " + profileName,
				ExecutableWhitelisted: executableWhitelisted,
				AllowListMiss:         true,
			}
		}
	}

	return ValidationResult{
		Passed:                true,
		Reason:                "OK",
		ExecutableWhitelisted: executableWhitelisted,
	}
}

func validatePipelineFilterSegment(seg command.Segment, position int) ValidationResult {
	scope := fmt.Sprintf("pipeline segment %d", position)

	switch seg.Executable {
	case "grep":
		return validatePipelineGrep(seg, scope)
	case "head":
		return validatePipelineOptionOnly(seg, scope, map[string]bool{
			"-q": true, "-v": true,
		}, map[string]bool{
			"-n": true, "-c": true,
		})
	case "tail":
		return validatePipelineOptionOnly(seg, scope, map[string]bool{
			"-q": true, "-v": true, "-f": true,
		}, map[string]bool{
			"-n": true, "-c": true,
		})
	case "sort":
		return validatePipelineOptionOnly(seg, scope, map[string]bool{
			"-r": true, "-u": true, "-n": true, "-h": true, "-V": true, "-f": true, "-b": true,
		}, map[string]bool{
			"-k": true, "-t": true,
		})
	case "uniq":
		return validatePipelineOptionOnly(seg, scope, map[string]bool{
			"-c": true, "-d": true, "-u": true, "-i": true,
		}, map[string]bool{
			"-f": true, "-s": true, "-w": true,
		})
	case "wc":
		return validatePipelineOptionOnly(seg, scope, map[string]bool{
			"-l": true, "-w": true, "-c": true, "-m": true, "-L": true,
		}, nil)
	case "cut":
		return validatePipelineOptionOnly(seg, scope, map[string]bool{
			"-s": true, "--complement": true,
		}, map[string]bool{
			"-d": true, "-f": true, "-c": true, "-b": true,
		})
	case "tr":
		return validatePipelineTR(seg, scope)
	default:
		return ValidationResult{
			Passed: false,
			Reason: fmt.Sprintf("%s executable is not an allowed pipeline filter", scope),
		}
	}
}

func validatePipelineGrep(seg command.Segment, scope string) ValidationResult {
	args := seg.Args
	patternCount := 0

	for i := 0; i < len(args); i++ {
		arg := args[i]
		position := i + 1
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			patternCount++
			continue
		}

		switch arg {
		case "-i", "-v", "-n", "-E", "-F", "-G", "-P", "-w", "-x", "-o", "-c":
			continue
		case "-m", "-A", "-B", "-C":
			i++
			if i >= len(args) {
				return ValidationResult{
					Passed: false,
					Reason: fmt.Sprintf("%s option at argument %d requires a value", scope, position),
				}
			}
			continue
		default:
			if strings.HasPrefix(arg, "--") {
				return ValidationResult{
					Passed: false,
					Reason: fmt.Sprintf("%s option at argument %d is not allowed for grep pipeline filters", scope, position),
				}
			}
			for _, ch := range arg[1:] {
				switch ch {
				case 'i', 'v', 'n', 'E', 'F', 'G', 'P', 'w', 'x', 'o', 'c':
					continue
				default:
					return ValidationResult{
						Passed: false,
						Reason: fmt.Sprintf("%s option at argument %d is not allowed for grep pipeline filters", scope, position),
					}
				}
			}
		}
	}

	if patternCount != 1 {
		return ValidationResult{
			Passed: false,
			Reason: fmt.Sprintf("%s grep filters must provide exactly one pattern and no file operands", scope),
		}
	}

	return ValidationResult{Passed: true, Reason: "OK"}
}

func validatePipelineOptionOnly(seg command.Segment, scope string, allowedFlags map[string]bool, valueFlags map[string]bool) ValidationResult {
	args := seg.Args
	for i := 0; i < len(args); i++ {
		arg := args[i]
		position := i + 1
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return ValidationResult{
				Passed: false,
				Reason: fmt.Sprintf("%s %s filters may only use stdin and options, not file operands", scope, seg.Executable),
			}
		}

		if valueFlags != nil && valueFlags[arg] {
			i++
			if i >= len(args) {
				return ValidationResult{
					Passed: false,
					Reason: fmt.Sprintf("%s option at argument %d requires a value", scope, position),
				}
			}
			continue
		}
		if allowedFlags != nil && allowedFlags[arg] {
			continue
		}

		if strings.HasPrefix(arg, "--") {
			return ValidationResult{
				Passed: false,
				Reason: fmt.Sprintf("%s option at argument %d is not allowed for %s pipeline filters", scope, position, seg.Executable),
			}
		}

		validCombined := true
		for _, ch := range arg[1:] {
			flag := "-" + string(ch)
			if allowedFlags == nil || !allowedFlags[flag] {
				validCombined = false
				break
			}
		}
		if !validCombined {
			return ValidationResult{
				Passed: false,
				Reason: fmt.Sprintf("%s option at argument %d is not allowed for %s pipeline filters", scope, position, seg.Executable),
			}
		}
	}

	return ValidationResult{Passed: true, Reason: "OK"}
}

func validatePipelineTR(seg command.Segment, scope string) ValidationResult {
	args := seg.Args
	operands := 0

	for i := 0; i < len(args); i++ {
		arg := args[i]
		position := i + 1
		if strings.HasPrefix(arg, "-") && arg != "-" && operands == 0 {
			switch arg {
			case "-d", "-s", "-c":
				continue
			default:
				return ValidationResult{
					Passed: false,
					Reason: fmt.Sprintf("%s option at argument %d is not allowed for tr pipeline filters", scope, position),
				}
			}
		}
		operands++
	}

	if operands != 2 {
		return ValidationResult{
			Passed: false,
			Reason: fmt.Sprintf("%s tr filters must provide exactly two character sets", scope),
		}
	}

	return ValidationResult{Passed: true, Reason: "OK"}
}

// ProfileNames returns a sorted list of all loaded profile names.
func (e *Engine) ProfileNames() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()

	names := make([]string, 0, len(e.profiles))
	for k := range e.profiles {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
