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
			tight: `{"profile_name":"p","whitelist_regex":["^/usr/bin/hostname\\s+\\S+$"]}`,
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
			tight: `{"profile_name":"p","whitelist_regex":["^/usr/bin/hostname\\s+\\S+$"]}`,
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
