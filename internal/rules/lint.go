package rules

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Loose-rule identifiers reported by Profile.LooseRules.  Each identifier names
// one way a rule profile can allow more than its author probably intended.
const (
	RuleUnrestrictedArguments = "unrestricted-arguments"
	RuleUnanchoredPattern     = "unanchored-pattern"
	RuleCatchAllAllow         = "catch-all-allow"
	RuleOpenPath              = "open-path"
	RuleProgramLauncher       = "program-launcher"
	RuleFileWriter            = "file-writer"
	RuleSudoOpen              = "sudo-open"
)

// allowAllPattern is the exception pattern used for the allow_all_commands
// setting, which is not a regular expression.
const allowAllPattern = "allow_all_commands"

// LintException records why loose-rule findings are accepted in a profile.
// Each pattern must name a pattern that exists in the profile (or
// allow_all_commands when the setting is true), so an exception cannot go
// stale silently.  An entry carries one pattern or a list of patterns.
type LintException struct {
	Rule     string   `json:"rule"`
	Pattern  string   `json:"pattern,omitempty"`
	Patterns []string `json:"patterns,omitempty"`
	Reason   string   `json:"reason"`
}

// patterns returns every pattern the exception covers.
func (e LintException) patterns() []string {
	if len(e.Patterns) > 0 {
		return e.Patterns
	}
	if e.Pattern != "" {
		return []string{e.Pattern}
	}
	return nil
}

// LooseRule is one loose-rule finding for a loaded rule profile.
type LooseRule struct {
	Profile        string `json:"profile"`
	Rule           string `json:"rule"`
	Pattern        string `json:"pattern"`
	Reason         string `json:"reason"`
	TighterExample string `json:"tighter_example"`
}

type ruleGuidance struct {
	reason  string
	tighter string
}

var lintRuleOrder = []string{
	RuleCatchAllAllow,
	RuleUnanchoredPattern,
	RuleUnrestrictedArguments,
	RuleOpenPath,
	RuleProgramLauncher,
	RuleFileWriter,
	RuleSudoOpen,
}

var lintRuleGuidance = map[string]ruleGuidance{
	RuleCatchAllAllow: {
		reason:  "the rule allows any command or executable, so the profile has no allowlist boundary and relies on blacklists alone.",
		tighter: "^whoami$",
	},
	RuleUnanchoredPattern: {
		reason:  "the pattern does not start with ^ and end with $, so it matches part of the value and accepts trailing text or a longer name.",
		tighter: "^ls(?: -l)?$",
	},
	RuleUnrestrictedArguments: {
		reason:  "the pattern leaves the argument tail open, so options and operands the author did not review also pass.",
		tighter: "^df(?: -h|-k|-T)?$",
	},
	RuleOpenPath: {
		reason:  "the pattern accepts an arbitrary path operand with no fixed folder, so the caller can name any file the SSH account can reach.",
		tighter: `^cat\s+/var/log/\S+$`,
	},
	RuleProgramLauncher: {
		reason:  "a program that can start another program from its arguments is allowed, so the program it names runs with the same SSH access.",
		tighter: "^systemctl status nginx$",
	},
	RuleFileWriter: {
		reason:  "a program that can write or change files or host state is allowed, so the profile can change the host and not only inspect it.",
		tighter: "^apt list --installed$",
	},
	RuleSudoOpen: {
		reason:  "the pattern allows sudo without fixing the command it runs, so any program can run with elevated rights.",
		tighter: `^sudo\s+/usr/bin/systemctl\s+restart\s+nginx\.service$`,
	},
}

// LintRuleIDs returns the loose-rule identifiers in report order.
func LintRuleIDs() []string {
	out := make([]string, len(lintRuleOrder))
	copy(out, lintRuleOrder)
	return out
}

// IsLintRule reports whether rule is a known loose-rule identifier.
func IsLintRule(rule string) bool {
	_, ok := lintRuleGuidance[rule]
	return ok
}

var (
	inlineFlagPrefix      = regexp.MustCompile(`^\(\?[imsU-]+\)`)
	openWildcardTail      = regexp.MustCompile(`(?:\\s\+?)?(?:\.\*|\.\+)\)?[?*+]?$`)
	genericOperandTokens  = regexp.MustCompile(`(?:\\S\+|\\S\*|\[\^\\s\]\+|\[\^ \]\+|\.\*)`)
	absoluteFolderPattern = regexp.MustCompile(`/[A-Za-z0-9_.-]`)
)

var launcherPrograms = []string{
	"sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "ash", "busybox",
	"env", "xargs", "nohup", "setsid", "timeout", "nice", "watch", "exec", "eval",
	"su", "ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat", "telnet",
	"ftp", "curl", "wget", "python", "python2", "python3", "perl", "ruby", "php",
	"node", "nodejs", "lua", "awk", "gawk", "mawk", "nawk", "find", "make", "cmake",
	"gcc", "cc", "g++", "go", "expect", "screen", "tmux", "at", "crontab", "docker",
	"podman", "nerdctl", "kubectl", "helm", "systemctl", "service", "pvesh", "pvecm",
	"qm", "pct", "pvesm",
}

var writerPrograms = []string{
	"tee", "cp", "mv", "rm", "rmdir", "ln", "chmod", "chown", "chgrp", "touch",
	"truncate", "dd", "mkfs", "shred", "wipefs", "fdisk", "parted", "gdisk",
	"install", "sed", "apt", "apt-get", "dpkg", "rpm", "yum", "dnf", "apk", "zypper",
	"pacman", "git", "tar", "unzip", "zip",
}

var pathPrograms = []string{
	"cat", "ls", "tail", "head", "grep", "zgrep", "less", "more", "find", "stat", "file", "du",
	"wc", "sed", "awk", "strings", "tar", "cp", "mv", "rm", "tee", "chmod", "chown", "ln",
	"touch", "truncate", "dd", "sort", "uniq", "cut",
}

// LooseRules returns the loose-rule findings for the profile, with recorded
// lint_exceptions applied.
func (p *Profile) LooseRules() []LooseRule {
	findings := &looseRuleCollector{profile: p}
	if p.AllowAllCommands {
		findings.add(RuleCatchAllAllow, allowAllPattern, "")
	}
	findings.lintWhitelists()
	findings.lintArgumentsLists()
	findings.lintExecutableList()
	sort.SliceStable(findings.items, func(i, j int) bool {
		if findings.items[i].Rule != findings.items[j].Rule {
			return lintRuleRank(findings.items[i].Rule) < lintRuleRank(findings.items[j].Rule)
		}
		return findings.items[i].Pattern < findings.items[j].Pattern
	})
	return findings.items
}

func lintRuleRank(rule string) int {
	for i, id := range lintRuleOrder {
		if id == rule {
			return i
		}
	}
	return len(lintRuleOrder)
}

type looseRuleCollector struct {
	profile *Profile
	items   []LooseRule
}

func (c *looseRuleCollector) add(rule, pattern, program string) {
	if c.profile.hasLintException(rule, pattern) {
		return
	}
	guidance := lintRuleGuidance[rule]
	reason := guidance.reason
	if program != "" {
		reason = fmt.Sprintf("%s: %s", program, reason)
	}
	c.items = append(c.items, LooseRule{
		Profile:        c.profile.ProfileName,
		Rule:           rule,
		Pattern:        pattern,
		Reason:         reason,
		TighterExample: guidance.tighter,
	})
}

func (p *Profile) hasLintException(rule, pattern string) bool {
	for _, ex := range p.LintExceptions {
		if ex.Rule != rule {
			continue
		}
		for _, covered := range ex.patterns() {
			if covered == pattern {
				return true
			}
		}
	}
	return false
}

func (c *looseRuleCollector) lintWhitelists() {
	for i, raw := range c.profile.WhitelistRegex {
		if c.isCatchAllCommand(i) {
			c.add(RuleCatchAllAllow, raw, "")
		}
		if !anchoredPattern(raw) {
			c.add(RuleUnanchoredPattern, raw, "")
		}
		if openArgumentTail(raw) {
			c.add(RuleUnrestrictedArguments, raw, "")
		}
		if program := firstPathProgram(raw); program != "" && hasUnrootedPath(raw) {
			c.add(RuleOpenPath, raw, program)
		}
		if sudoOpen(raw) {
			c.add(RuleSudoOpen, raw, "")
		}
		if len(c.profile.ExecutableWhitelistRegex) == 0 {
			c.addProgramCapability(raw, leadingPrograms(raw))
		}
	}
}

func (c *looseRuleCollector) lintArgumentsLists() {
	for _, raw := range c.profile.ArgumentsWhitelistRegex {
		if !anchoredPattern(raw) {
			c.add(RuleUnanchoredPattern, raw, "")
		}
		if openArgumentTail(raw) {
			c.add(RuleUnrestrictedArguments, raw, "")
		}
	}
}

func (c *looseRuleCollector) lintExecutableList() {
	for i, raw := range c.profile.ExecutableWhitelistRegex {
		if c.isCatchAllExecutable(i) {
			c.add(RuleCatchAllAllow, raw, "")
		}
		if !anchoredPattern(raw) {
			c.add(RuleUnanchoredPattern, raw, "")
		}
		if c.isCatchAllExecutable(i) {
			continue
		}
		re := c.profile.compiledExecutableWhitelist[i]
		if program := firstMatchingProgram(re, launcherPrograms); program != "" {
			c.add(RuleProgramLauncher, raw, program)
			continue
		}
		if program := firstProgramInList(leadingPrograms(raw), launcherPrograms); program != "" {
			c.add(RuleProgramLauncher, raw, program)
			continue
		}
		if program := firstMatchingProgram(re, writerPrograms); program != "" {
			c.add(RuleFileWriter, raw, program)
			continue
		}
		if program := firstProgramInList(leadingPrograms(raw), writerPrograms); program != "" {
			c.add(RuleFileWriter, raw, program)
		}
	}
}

func (c *looseRuleCollector) addProgramCapability(pattern string, programs []string) {
	if program := firstProgramInList(programs, launcherPrograms); program != "" {
		c.add(RuleProgramLauncher, pattern, program)
		return
	}
	if program := firstProgramInList(programs, writerPrograms); program != "" {
		c.add(RuleFileWriter, pattern, program)
	}
}

// firstProgramInList returns the first concrete program name in list that any
// candidate fragment matches, or "" when none matches.  Each fragment is
// compiled once and matched against every name in list.
func firstProgramInList(programs, list []string) string {
	for _, program := range programs {
		if name := firstListedProgram(program, list); name != "" {
			return name
		}
	}
	return ""
}

// firstListedProgram returns the first program name in list the candidate
// fragment matches, or "" when none matches.  A fragment written without
// regular-expression syntax is compared as plain text, so a concrete program
// name needs no compilation.
func firstListedProgram(fragment string, list []string) string {
	if !strings.ContainsAny(fragment, programNameSyntaxChars) {
		for _, name := range list {
			if fragment == strings.ToLower(name) {
				return name
			}
		}
		return ""
	}
	re, err := regexp.Compile("^(?:" + fragment + ")$")
	if err != nil {
		return ""
	}
	for _, name := range list {
		if re.MatchString(strings.ToLower(name)) {
			return name
		}
	}
	return ""
}

// programNameSyntaxChars are the regular-expression characters a candidate
// fragment can carry.  A fragment without any of them is a literal program
// name and is compared as text.
const programNameSyntaxChars = `\.+*?()|[]{}^$`

func firstPathProgram(raw string) string {
	return firstProgramInList(leadingPrograms(raw), pathPrograms)
}

func firstMatchingProgram(re *regexp.Regexp, programs []string) string {
	for _, program := range programs {
		if re.MatchString(program) {
			return program
		}
	}
	return ""
}

var catchAllCommands = []string{"x", "x y", "rm -rf /tmp/example", "a b c d e", "whoami"}
var catchAllExecutables = []string{"sh", "x", "python3", "dd", "systemctl"}

func (c *looseRuleCollector) isCatchAllCommand(index int) bool {
	return matchesAll(c.profile.compiledWhitelist[index], catchAllCommands)
}

func (c *looseRuleCollector) isCatchAllExecutable(index int) bool {
	return matchesAll(c.profile.compiledExecutableWhitelist[index], catchAllExecutables)
}

func matchesAll(re *regexp.Regexp, samples []string) bool {
	for _, sample := range samples {
		if !re.MatchString(sample) {
			return false
		}
	}
	return true
}

func anchoredPattern(raw string) bool {
	value := strings.TrimSpace(raw)
	value = inlineFlagPrefix.ReplaceAllString(value, "")
	return strings.HasPrefix(value, "^") && strings.HasSuffix(value, "$")
}

func openArgumentTail(raw string) bool {
	body := strings.TrimSuffix(strings.TrimSpace(raw), "$")
	if openWildcardTail.MatchString(body) {
		return true
	}
	if trailingOpenClass(body) {
		return true
	}
	if openClassRun(body) {
		return true
	}
	if operandGroupTail(body) {
		return true
	}
	return parsedOpenArgumentTail(raw)
}

func isProgramNameRune(r rune) bool {
	return r == '.' || r == '_' || r == '-' ||
		(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

func hasUnrootedPath(raw string) bool {
	if absoluteFolderPattern.MatchString(raw) {
		return false
	}
	for _, loc := range genericOperandTokens.FindAllStringIndex(raw, -1) {
		if loc[0] == 0 {
			return true
		}
		if raw[loc[0]-1] != '/' {
			return true
		}
	}
	return false
}

func sudoOpen(raw string) bool {
	value := strings.TrimSpace(raw)
	value = inlineFlagPrefix.ReplaceAllString(value, "")
	if !strings.HasPrefix(value, "^sudo") {
		return false
	}
	rest := strings.TrimSuffix(strings.TrimPrefix(value, "^sudo"), "$")
	for _, separator := range []string{`\s+`, `\s`, " "} {
		if strings.HasPrefix(rest, separator) {
			rest = strings.TrimPrefix(rest, separator)
			break
		}
	}
	if rest == "" {
		return false
	}
	switch rest[0] {
	case '\\', '[', '.', '(':
		return true
	default:
		return openArgumentTail(raw)
	}
}

func patternUniverse(p *Profile) map[string]bool {
	known := make(map[string]bool)
	for _, list := range [][]string{
		p.WhitelistRegex, p.BlacklistRegex, p.ExecutableWhitelistRegex,
		p.ExecutableBlacklistRegex, p.ArgumentsWhitelistRegex, p.ArgumentsBlacklistRegex,
	} {
		for _, raw := range list {
			known[raw] = true
		}
	}
	if p.AllowAllCommands {
		known[allowAllPattern] = true
	}
	return known
}

// validateLintExceptions refuses an exception that names an unknown rule, a
// missing reason or a pattern the profile does not contain.
func validateLintExceptions(p *Profile) error {
	known := patternUniverse(p)
	for i, ex := range p.LintExceptions {
		if !IsLintRule(ex.Rule) {
			return fmt.Errorf("lint_exceptions[%d] names unknown rule %q", i, ex.Rule)
		}
		if len(ex.Pattern) > 0 && len(ex.Patterns) > 0 {
			return fmt.Errorf("lint_exceptions[%d] must use pattern or patterns, not both", i)
		}
		covered := ex.patterns()
		if len(covered) == 0 {
			return fmt.Errorf("lint_exceptions[%d] pattern must not be empty", i)
		}
		for _, pattern := range covered {
			if !known[pattern] {
				return fmt.Errorf("lint_exceptions[%d] pattern %q is not a pattern in this profile", i, pattern)
			}
		}
		if strings.TrimSpace(ex.Reason) == "" {
			return fmt.Errorf("lint_exceptions[%d] reason must not be empty", i)
		}
	}
	return nil
}
