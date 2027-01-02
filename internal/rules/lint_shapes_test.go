package rules

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestLooseRulesCoverRemainingShapeVariants(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		rule  string
		loose string
		tight string
	}{
		{
			name:  "argument tail character class variant",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^,.]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "argument tail character class variant dotted",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^.]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "argument tail character class variant slash",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^/]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "argument tail character class variant dash",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^-]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "argument tail character class variant colon",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^:]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "argument tail character class variant combined",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^\\s/]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "argument tail character class variant separator",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^;]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "repeated operand group operand first",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\S+\\s+)*\\S+$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "repeated operand group leading separator",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+\\S(?:\\s\\S)*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "repeated operand group required separator",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\s+\\S+)*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "absolute path program alternation executable",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^/usr/bin/(env|nohup)$"],"whitelist_regex":["^/usr/bin/(env|nohup)$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^/usr/bin/hostname$"],"whitelist_regex":["^/usr/bin/hostname$"]}`,
		},
		{
			name:  "absolute path program alternation whitelist operand",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^/usr/bin/(env|nohup)\\s+\\S+$"]}`,
			tight: `{"profile_name":"p","whitelist_regex":["^/usr/bin/hostname\\s+-f$"]}`,
		},
		{
			name:  "absolute path writer alternation executable",
			rule:  RuleFileWriter,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^/usr/bin/(tee|cp)$"],"whitelist_regex":["^/usr/bin/(tee|cp)$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^/usr/bin/hostname$"],"whitelist_regex":["^/usr/bin/hostname$"]}`,
		},
		{
			name:  "absolute path writer alternation whitelist operand",
			rule:  RuleFileWriter,
			loose: `{"profile_name":"p","whitelist_regex":["^/bin/(cp|tee)\\s+\\S+$"]}`,
			tight: `{"profile_name":"p","whitelist_regex":["^/usr/bin/hostname\\s+-f$"]}`,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			profile, err := loadTestProfile(t, tc.loose)
			if err != nil {
				t.Fatalf("load loose profile: %v", err)
			}
			if findings := profile.LooseRules(); !hasFinding(findings, tc.rule) {
				t.Fatalf("loose profile did not report %s: %+v", tc.rule, findings)
			}

			tight, err := loadTestProfile(t, tc.tight)
			if err != nil {
				t.Fatalf("load tight profile: %v", err)
			}
			if tightFindings := tight.LooseRules(); len(tightFindings) != 0 {
				t.Fatalf("tight profile reported findings: %+v", tightFindings)
			}
		})
	}
}

func TestLeadingProgramsReadParsedPattern(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		pattern string
		want    string
	}{
		{name: "plain name", pattern: `^hostname$`, want: "hostname"},
		{name: "absolute path", pattern: `^/usr/bin/env$`, want: "env"},
		{name: "alternation", pattern: `^(env|nohup)\s+\S+$`, want: "env,nohup"},
		{name: "path alternation", pattern: `^/usr/bin/(env|nohup)$`, want: "env,nohup"},
		{name: "optional path prefix", pattern: `^/(?:usr/)?bin/(env|nohup)$`, want: "env,nohup"},
		{name: "optional argument group", pattern: `^df(?: -h|-k|-T)?$`, want: "df,df-(?:k|t)"},
		{name: "named capture group", pattern: `^(?P<x>env)\s+\S+$`, want: "env"},
		{name: "hex escaped name", pattern: `^\x65nv\s+\S+$`, want: "env"},
		{name: "hex escaped path", pattern: `^\x2fusr\x2fbin\x2fenv\s+\S+$`, want: "env"},
		{name: "braced hex escape", pattern: `^\x{65}nv\s+\S+$`, want: "env"},
		{name: "octal escape", pattern: `^\145nv\s+\S+$`, want: "env"},
		{name: "other octal letter", pattern: `^\141nv\s+\S+$`, want: "anv"},
		{name: "character class letter", pattern: `^[e]nv\s+\S+$`, want: "env"},
		{name: "inline flag group", pattern: `(?i:^env\s+\S+$)`, want: "env"},
		{name: "upper case name", pattern: `^ENV\s+\S+$`, want: "env"},
		{name: "upper case path with flag", pattern: `(?i)^/USR/BIN/ENV\s+\S+$`, want: "env"},
		{name: "leading whitespace name", pattern: `^\s*env\s+\S+$`, want: "env"},
		{name: "leading whitespace path", pattern: `^\s*/usr/bin/env\s+\S+$`, want: "env"},
		{name: "mixed alternation whitespace first", pattern: `^( env|nohup)\s+\S+$`, want: "nohup"},
		{name: "mixed alternation whitespace second", pattern: `^(env| nohup)\s+\S+$`, want: "env"},
		{name: "mixed path alternation whitespace first", pattern: `^/usr/bin/( env|nohup)\s+\S+$`, want: "nohup"},
		{name: "mixed path alternation whitespace second", pattern: `^/usr/bin/(env| nohup)\s+\S+$`, want: "env"},
		{name: "mixed non-capturing alternation", pattern: `^(?: env|nohup)\s+\S+$`, want: "nohup"},
		{name: "mixed path alternation without operand", pattern: `^/usr/bin/( env|nohup)$`, want: "nohup"},
		{name: "mixed whitespace escape member", pattern: `^(\senv|nohup)\s+\S+$`, want: "nohup"},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := strings.Join(leadingPrograms(tc.pattern), ",")
			if got != tc.want {
				t.Fatalf("leadingPrograms(%q) = %q, want %q", tc.pattern, got, tc.want)
			}
		})
	}
}

func TestLeadingProgramsReadWideAlternation(t *testing.T) {
	t.Parallel()

	const leaders = "abcdefghijklmnopqrstuvwxyz0123456789"
	fillers := make([]string, 0, 64)
	for i := 0; i < 64; i++ {
		fillers = append(fillers, fmt.Sprintf("%c%d", leaders[i%len(leaders)], i))
	}
	cases := []struct {
		name  string
		names []string
	}{
		{name: "launchers last", names: append(append([]string{}, fillers...), "env", "nohup")},
		{name: "launchers first", names: append([]string{"env", "nohup"}, fillers...)},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pattern := "^(" + strings.Join(tc.names, "|") + `)\s+\S+$`
			got := leadingPrograms(pattern)
			if len(got) != len(tc.names) {
				t.Fatalf("leadingPrograms(%d members) returned %d names, want %d", len(tc.names), len(got), len(tc.names))
			}
			for _, want := range []string{"env", "nohup"} {
				if !leadingProgramsName(got, want) {
					t.Fatalf("leadingPrograms did not name %s: %v", want, got)
				}
			}

			profileJSON := fmt.Sprintf(`{"profile_name":"p","whitelist_regex":[%q]}`, pattern)
			profile, err := loadTestProfile(t, profileJSON)
			if err != nil {
				t.Fatalf("load wide alternation profile: %v", err)
			}
			if findings := profile.LooseRules(); !hasFinding(findings, RuleProgramLauncher) {
				t.Fatalf("wide alternation profile did not report %s: %+v", RuleProgramLauncher, findings)
			}
		})
	}
}

func leadingProgramsName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func TestLooseRulesCoverProgramAndClassRunSpellings(t *testing.T) {
	t.Parallel()

	const tightProgram = `{"profile_name":"p","executable_whitelist_regex":["^hostname$"],"whitelist_regex":["^hostname$"]}`
	const tightCat = `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`

	cases := []struct {
		name  string
		rule  string
		loose string
		tight string
	}{
		{
			name:  "escaped program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^\\x65nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "escaped program path",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^\\x2fusr\\x2fbin\\x2fenv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "braced escape program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^\\x{65}nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "octal escape program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^\\145nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "character class program letter",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^[e]nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "named group program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^(?P<x>env)\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "inline flag group program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["(?i:^env\\s+\\S+$)"]}`,
			tight: tightProgram,
		},
		{
			name:  "upper case program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^ENV\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "upper case program path",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["(?i)^/USR/BIN/ENV\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "leading whitespace before program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^\\s*env\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "leading whitespace before program path",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^\\s*/usr/bin/env\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "escaped executable allowlist entry",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^\\x2fusr\\x2fbin\\x2fenv$"],"whitelist_regex":["^\\x2fusr\\x2fbin\\x2fenv$"]}`,
			tight: tightProgram,
		},
		{
			name:  "mixed alternation member program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^( env|nohup)\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "mixed alternation member program path",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^/usr/bin/( env|nohup)\\s+\\S+$"]}`,
			tight: `{"profile_name":"p","whitelist_regex":["^/usr/bin/hostname\\s+-f$"]}`,
		},
		{
			name:  "class run before a fixed tail",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+[^,]*\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "class run before an operand tail",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^head$"],"whitelist_regex":["^head\\s+[^,]*\\S*$"]}`,
			tight: tightCat,
		},
		{
			name:  "bounded-look class run",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+[^,]{1,}\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "grouped class run",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:[^,])*\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "escaped space separator in repeated group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\S+\\ \\S+)*\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "escaped tab separator in repeated group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\S+\\t\\S+)*\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "hex escaped separator in repeated group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\S+\\x20\\S+)*\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "octal escaped separator in repeated group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\S+\\040\\S+)*\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "class separator in repeated group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\S+[ ]\\S+)*\\S+$"]}`,
			tight: tightCat,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			profile, err := loadTestProfile(t, tc.loose)
			if err != nil {
				t.Fatalf("load loose profile: %v", err)
			}
			if findings := profile.LooseRules(); !hasFinding(findings, tc.rule) {
				t.Fatalf("loose profile did not report %s: %+v", tc.rule, findings)
			}

			tight, err := loadTestProfile(t, tc.tight)
			if err != nil {
				t.Fatalf("load tight profile: %v", err)
			}
			if tightFindings := tight.LooseRules(); len(tightFindings) != 0 {
				t.Fatalf("tight profile reported findings: %+v", tightFindings)
			}
		})
	}
}

func TestLooseRulesCoverOptionalMemberShapes(t *testing.T) {
	t.Parallel()

	const tightProfile = `{"profile_name":"p","executable_whitelist_regex":["^hostname$"],"whitelist_regex":["^hostname\\s+-f$"]}`

	cases := []struct {
		name  string
		loose string
	}{
		{
			name:  "optional empty member before launcher alternation",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(x|)(env|nohup))\\s+\\S+$"]}`,
		},
		{
			name:  "three way optional empty member",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(x|y|)(env|nohup))\\s+\\S+$"]}`,
		},
		{
			name:  "top level optional empty group before launcher alternation",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:x|)(env|nohup)\\s+\\S+$"]}`,
		},
		{
			name:  "star repeated member before launcher alternation",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(x)*(env|nohup))\\s+\\S+$"]}`,
		},
		{
			name:  "quest member before launcher alternation",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(x)?(env|nohup))\\s+\\S+$"]}`,
		},
		{
			name:  "empty member first before launcher alternation",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(|x)(env|nohup))\\s+\\S+$"]}`,
		},
		{
			name:  "empty member with a stopping alternative",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(x\\s?|)(env|nohup))\\s+\\S+$"]}`,
		},
		{
			name:  "bounded repeated optional empty member",
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(x|){0,2}(env|nohup))\\s+\\S+$"]}`,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			profile, err := loadTestProfile(t, tc.loose)
			if err != nil {
				t.Fatalf("load loose profile: %v", err)
			}
			if findings := profile.LooseRules(); !hasFinding(findings, RuleProgramLauncher) {
				t.Fatalf("loose profile did not report %s: %+v", RuleProgramLauncher, findings)
			}

			tight, err := loadTestProfile(t, tightProfile)
			if err != nil {
				t.Fatalf("load tight profile: %v", err)
			}
			if tightFindings := tight.LooseRules(); len(tightFindings) != 0 {
				t.Fatalf("tight profile reported findings: %+v", tightFindings)
			}
		})
	}
}

func TestLeadingProgramsReadOptionalMembers(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		pattern string
		want    []string
	}{
		{
			name:    "optional empty member before launcher alternation",
			pattern: `^(?:(x|)(env|nohup))\s+\S+$`,
			want:    []string{"env", "nohup"},
		},
		{
			name:    "three way optional empty member",
			pattern: `^(?:(x|y|)(env|nohup))\s+\S+$`,
			want:    []string{"env", "nohup"},
		},
		{
			name:    "top level optional empty group",
			pattern: `^(?:x|)(env|nohup)\s+\S+$`,
			want:    []string{"env", "nohup"},
		},
		{
			name:    "star repeated member",
			pattern: `^(?:(x)*(env|nohup))\s+\S+$`,
			want:    []string{"env", "nohup"},
		},
		{
			name:    "quest member",
			pattern: `^(?:(x)?(env|nohup))\s+\S+$`,
			want:    []string{"env", "nohup"},
		},
		{
			name:    "empty member with a stopping alternative",
			pattern: `^(?:(x\s?|)(env|nohup))\s+\S+$`,
			want:    []string{"env", "nohup"},
		},
		{
			name:    "ordinary name behind an optional empty member",
			pattern: `^(?:(x|)hostname)\s+\S+$`,
			want:    []string{"hostname"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := leadingPrograms(tc.pattern)
			for _, want := range tc.want {
				if !programNamesContain(got, want) {
					t.Fatalf("leadingPrograms(%q) = %v, want it to name %q", tc.pattern, got, want)
				}
			}
		})
	}
}

func TestLooseRulesAcceptsNonLauncherBehindOptionalMember(t *testing.T) {
	t.Parallel()

	profile, err := loadTestProfile(t, `{"profile_name":"p","whitelist_regex":["^(?:(x|)hostname)\\s+-f$"]}`)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if findings := profile.LooseRules(); len(findings) != 0 {
		t.Fatalf("profile reported findings: %+v", findings)
	}
}

func TestLeadingProgramsBoundsCandidateAllocation(t *testing.T) {
	const members = 800
	names := make([]string, members)
	for i := range names {
		names[i] = fmt.Sprintf("q%02dzz%d", i, i%7)
	}
	alt := "(?:" + strings.Join(names, "|") + ")"
	pattern := "^" + alt + alt + `\s+\S+$`

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := leadingPrograms(pattern)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc

	if len(got) != 64 {
		t.Fatalf("leadingPrograms returned %d candidates, want 64", len(got))
	}
	const allocLimit = 2 << 20
	if allocated > allocLimit {
		t.Fatalf("leadingPrograms allocated %d bytes, want at most %d", allocated, allocLimit)
	}
}

func TestFirstProgramInListPlainFragmentsAllocateNothing(t *testing.T) {
	const fragments = 1000
	programs := make([]string, fragments)
	for i := range programs {
		programs[i] = fmt.Sprintf("q%03dzq%d", i, i%7)
	}
	programs[fragments-1] = "bash"

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := firstProgramInList(programs, launcherPrograms)
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc

	if got != "bash" {
		t.Fatalf("firstProgramInList returned %q, want bash", got)
	}
	const allocLimit = 64 << 10
	if allocated > allocLimit {
		t.Fatalf("firstProgramInList allocated %d bytes, want at most %d", allocated, allocLimit)
	}
}

func TestFirstProgramInListReportsFirstMatchingName(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		programs []string
		list     []string
		want     string
	}{
		{name: "plain name", programs: []string{"zz", "bash"}, list: launcherPrograms, want: "bash"},
		{name: "list name is lowered", programs: []string{"bash"}, list: []string{"BASH"}, want: "BASH"},
		{name: "class fragment", programs: []string{"[sb]h"}, list: launcherPrograms, want: "sh"},
		{name: "wildcard fragment", programs: []string{"e.v"}, list: launcherPrograms, want: "env"},
		{name: "first list entry wins", programs: []string{"(?:bash|sh)"}, list: launcherPrograms, want: "sh"},
		{name: "unparsable fragment skipped", programs: []string{"(", "tee"}, list: writerPrograms, want: "tee"},
		{name: "plain miss", programs: []string{"zz"}, list: launcherPrograms, want: ""},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := firstProgramInList(tc.programs, tc.list); got != tc.want {
				t.Fatalf("firstProgramInList(%v, %v) = %q, want %q", tc.programs, tc.list, got, tc.want)
			}
		})
	}
}

func programNamesContain(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func TestLooseRulesCoverProgramWildcardsAndClassSpellings(t *testing.T) {
	t.Parallel()

	const tightProgram = `{"profile_name":"p","executable_whitelist_regex":["^hostname$"],"whitelist_regex":["^hostname$"]}`
	const tightCat = `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`

	cases := []struct {
		name  string
		rule  string
		loose string
		tight string
	}{
		{
			name:  "wildcard letter in program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^e.v\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "two-letter class in program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^[en]nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "class range in program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^[e-o]nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "bounded wildcard tail in program name",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^(?:(x|)(e.{0,2}))\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "POSIX class separator in repeated group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:\\S+[[:space:]]+)*\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "POSIX class operand run",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+[a-z[:space:]]*$"]}`,
			tight: tightCat,
		},
		{
			name:  "POSIX class alone run",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+[[:space:][:alpha:]]*$"]}`,
			tight: tightCat,
		},
		{
			name:  "class run between optional single quotes",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+'?[^,]*'?\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "class run between optional double quotes",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+\"?[^,]*\"?\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "class run between grouped optional quotes",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:')?[^,]*(?:')?\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "class run between counted optional quotes",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+'{0,1}[^,]*'{0,1}\\s+\\S+$"]}`,
			tight: tightCat,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			profile, err := loadTestProfile(t, tc.loose)
			if err != nil {
				t.Fatalf("load loose profile: %v", err)
			}
			if findings := profile.LooseRules(); !hasFinding(findings, tc.rule) {
				t.Fatalf("loose profile did not report %s: %+v", tc.rule, findings)
			}

			tight, err := loadTestProfile(t, tc.tight)
			if err != nil {
				t.Fatalf("load tight profile: %v", err)
			}
			if tightFindings := tight.LooseRules(); len(tightFindings) != 0 {
				t.Fatalf("tight profile reported findings: %+v", tightFindings)
			}
		})
	}
}

func TestLooseRulesAcceptQuotedOperandAndNarrowClassControls(t *testing.T) {
	t.Parallel()

	profiles := []string{
		`{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+'[^']*'\\s+/var/log/\\S+$"]}`,
		`{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+'[^']*'$"]}`,
		`{"profile_name":"p","executable_whitelist_regex":["^ls$"],"whitelist_regex":["^ls\\s+[a-z]+$"]}`,
	}
	for _, raw := range profiles {
		raw := raw
		t.Run(raw, func(t *testing.T) {
			t.Parallel()

			profile, err := loadTestProfile(t, raw)
			if err != nil {
				t.Fatalf("load profile: %v", err)
			}
			if findings := profile.LooseRules(); len(findings) != 0 {
				t.Fatalf("profile reported findings: %+v", findings)
			}
		})
	}
}

func TestLeadingProgramsReadWildcardAndClassTokens(t *testing.T) {
	t.Parallel()

	patterns := []string{
		`^.nv\s+\S+$`,
		`^[en]nv\s+\S+$`,
		`^[e-o]nv\s+\S+$`,
		`^(?:(x|)(e.{0,2}))\s+\S+$`,
		`^[a-z]+\s+\S+$`,
	}
	for _, pattern := range patterns {
		pattern := pattern
		t.Run(pattern, func(t *testing.T) {
			t.Parallel()

			matched := false
			for _, candidate := range leadingPrograms(pattern) {
				re, err := regexp.Compile("^(?:" + candidate + ")$")
				if err == nil && re.MatchString("env") {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("leadingPrograms(%q) = %v, none matches env", pattern, leadingPrograms(pattern))
			}
		})
	}
}

func TestLooseRulesCoverProgramPathAndGroupedQuotedShapes(t *testing.T) {
	t.Parallel()

	const tightProgram = `{"profile_name":"p","whitelist_regex":["^hostname$"]}`
	const tightCat = `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`

	cases := []struct {
		name  string
		rule  string
		loose string
		tight string
	}{
		{
			name:  "program token class with separator",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^\\Snv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "program token negated class with separator",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^[^a]nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "program token class member list with separator",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^[a-z/v]nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "program token path before class",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^/[a-z]nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "program token wide negated class with separator",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^[^f-z]nv\\s+\\S+$"]}`,
			tight: tightProgram,
		},
		{
			name:  "quoted span inside optional group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:'[^,]*')?\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "quoted span with inner group inside optional group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+('(?:[^,]*)')?\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "quoted span inside starred group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:'[^,]*')*\\s+\\S+$"]}`,
			tight: tightCat,
		},
		{
			name:  "quoted span inside nested optional group",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+(?:(?:'[^,]*'))?\\s+\\S+$"]}`,
			tight: tightCat,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			profile, err := loadTestProfile(t, tc.loose)
			if err != nil {
				t.Fatalf("load loose profile: %v", err)
			}
			if findings := profile.LooseRules(); !hasFinding(findings, tc.rule) {
				t.Fatalf("loose profile did not report %s: %+v", tc.rule, findings)
			}

			tight, err := loadTestProfile(t, tc.tight)
			if err != nil {
				t.Fatalf("load tight profile: %v", err)
			}
			if tightFindings := tight.LooseRules(); len(tightFindings) != 0 {
				t.Fatalf("tight profile reported findings: %+v", tightFindings)
			}
		})
	}
}
