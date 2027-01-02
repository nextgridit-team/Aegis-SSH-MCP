package rules

import "testing"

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

func programNamesContain(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}
