package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadTestProfile(t *testing.T, body string) (*Profile, error) {
	t.Helper()

	dir := t.TempDir()
	path := writeProfile(t, dir, "profile.json", body)
	return loadProfile(path)
}

func hasFinding(findings []LooseRule, rule string) bool {
	for _, finding := range findings {
		if finding.Rule == rule {
			return true
		}
	}
	return false
}

func TestBundledProfilesProduceNoLooseRules(t *testing.T) {
	t.Parallel()

	files, err := InspectDir(filepath.Join("..", "..", "rules"))
	if err != nil {
		t.Fatalf("inspect bundled rules: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("no bundled rule profiles loaded")
	}
	for _, file := range files {
		if file.Err != nil {
			t.Fatalf("bundled profile %s failed to load: %v", file.Name, file.Err)
		}
		for _, finding := range file.Profile.LooseRules() {
			t.Errorf("bundled profile %s reports loose rule %s on %q: %s",
				file.Name, finding.Rule, finding.Pattern, finding.Reason)
		}
	}
}

func TestLooseRulesReportEachCheckAndAcceptTightNeighbours(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		rule  string
		loose string
		tight string
	}{
		{
			name:  "unrestricted arguments",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"whitelist_regex":["^df(\\s+.*)?$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"whitelist_regex":["^df(?: -h|-k)?$"]}`,
		},
		{
			name:  "unrestricted repeated operands",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+(\\s+\\S+)*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "unrestricted arguments character class",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+[\\s\\S]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "unrestricted arguments negated class",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+[^ ]*$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "unrestricted arguments lazy optional tail",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat(?:\\s.*?)?$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat(?: -h)?$"]}`,
		},
		{
			name:  "unrestricted arguments repeated token class",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+\\S{1,}$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "unrestricted arguments open class repeat",
			rule:  RuleUnrestrictedArguments,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+.{1,}$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "unanchored pattern",
			rule:  RuleUnanchoredPattern,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"whitelist_regex":["^df\\s+-h"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"whitelist_regex":["^df\\s+-h$"]}`,
		},
		{
			name:  "catch-all allow",
			rule:  RuleCatchAllAllow,
			loose: `{"profile_name":"p","allow_all_commands":true}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^whoami$"]}`,
		},
		{
			name:  "open path",
			rule:  RuleOpenPath,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+\\S+$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "program launcher",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^bash$"],"whitelist_regex":["^bash\\s+-c\\s+whoami$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^whoami$"],"whitelist_regex":["^whoami$"]}`,
		},
		{
			name:  "file writer",
			rule:  RuleFileWriter,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^tee$"],"whitelist_regex":["^tee\\s+/var/log/out$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^cat$"],"whitelist_regex":["^cat\\s+/var/log/\\S+$"]}`,
		},
		{
			name:  "sudo open",
			rule:  RuleSudoOpen,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^sudo$"],"whitelist_regex":["^sudo\\s+\\S+$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^sudo$"],"whitelist_regex":["^sudo\\s+/usr/bin/systemctl\\s+status\\s+nginx$"]}`,
		},
		{
			name:  "program launcher absolute path",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","whitelist_regex":["^/usr/bin/env\\s+\\S+$"]}`,
			tight: `{"profile_name":"p","whitelist_regex":["^/usr/bin/hostname$"]}`,
		},
		{
			name:  "file writer absolute path",
			rule:  RuleFileWriter,
			loose: `{"profile_name":"p","whitelist_regex":["^/bin/cp\\s+\\S+$"]}`,
			tight: `{"profile_name":"p","whitelist_regex":["^/usr/bin/hostname$"]}`,
		},
		{
			name:  "program launcher absolute executable path",
			rule:  RuleProgramLauncher,
			loose: `{"profile_name":"p","executable_whitelist_regex":["^/usr/bin/python3$"],"whitelist_regex":["^/usr/bin/python3$"]}`,
			tight: `{"profile_name":"p","executable_whitelist_regex":["^/usr/bin/hostname$"],"whitelist_regex":["^/usr/bin/hostname$"]}`,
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
			findings := profile.LooseRules()
			if !hasFinding(findings, tc.rule) {
				t.Fatalf("loose profile did not report %s: %+v", tc.rule, findings)
			}
			for _, finding := range findings {
				if finding.Reason == "" || finding.TighterExample == "" {
					t.Fatalf("finding %s lacks reason or tighter example: %+v", finding.Rule, finding)
				}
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

func TestLintExceptionSuppressesOneRecordedFinding(t *testing.T) {
	t.Parallel()

	profile, err := loadTestProfile(t, `{
  "profile_name": "p",
  "executable_whitelist_regex": ["^df$"],
  "whitelist_regex": ["^df(\\s+.*)?$"],
  "lint_exceptions": [
    {"rule": "unrestricted-arguments", "pattern": "^df(\\s+.*)?$", "reason": "df only prints filesystem usage"}
  ]
}`)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if findings := profile.LooseRules(); len(findings) != 0 {
		t.Fatalf("recorded exception did not suppress the finding: %+v", findings)
	}
}

func TestProfileExceptionListCoversPatterns(t *testing.T) {
	t.Parallel()

	profile, err := loadTestProfile(t, `{
  "profile_name": "p",
  "executable_whitelist_regex": ["^df$", "^free$"],
  "whitelist_regex": ["^df(\\s+.*)?$", "^free(\\s+.*)?$"],
  "lint_exceptions": [
    {"rule": "unrestricted-arguments", "patterns": ["^df(\\s+.*)?$", "^free(\\s+.*)?$"], "reason": "read-only display commands"}
  ]
}`)
	if err != nil {
		t.Fatalf("load profile: %v", err)
	}
	if findings := profile.LooseRules(); len(findings) != 0 {
		t.Fatalf("recorded exceptions did not suppress the findings: %+v", findings)
	}
}

func TestProfileRejectsInvalidLintExceptions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "unknown rule",
			body: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"lint_exceptions":[{"rule":"no-such-rule","pattern":"^df$","reason":"x"}]}`,
			want: "unknown rule",
		},
		{
			name: "pattern not in profile",
			body: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"lint_exceptions":[{"rule":"file-writer","pattern":"^tee$","reason":"x"}]}`,
			want: "not a pattern in this profile",
		},
		{
			name: "empty reason",
			body: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"lint_exceptions":[{"rule":"file-writer","pattern":"^df$","reason":"  "}]}`,
			want: "reason must not be empty",
		},
		{
			name: "pattern and patterns",
			body: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"lint_exceptions":[{"rule":"file-writer","pattern":"^df$","patterns":["^df$"],"reason":"x"}]}`,
			want: "not both",
		},
		{
			name: "missing pattern",
			body: `{"profile_name":"p","executable_whitelist_regex":["^df$"],"lint_exceptions":[{"rule":"file-writer","reason":"x"}]}`,
			want: "pattern must not be empty",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, err := loadTestProfile(t, tc.body)
			if err == nil {
				t.Fatal("expected invalid lint exception to be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestInspectDirReportsBrokenFileBesideValidProfiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeProfile(t, dir, "a-good.json", `{"profile_name":"good","executable_whitelist_regex":["^whoami$"]}`)
	writeProfile(t, dir, "b-broken.json", `{"profile_name":`)
	writeProfile(t, dir, "c-duplicate.json", `{"profile_name":"good","executable_whitelist_regex":["^uptime$"]}`)

	results, err := InspectDir(dir)
	if err != nil {
		t.Fatalf("inspect dir: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected three file results, got %d", len(results))
	}
	if results[0].Name != "a-good.json" || results[0].Err != nil || results[0].Profile == nil {
		t.Fatalf("valid profile was not loaded beside the broken files: %+v", results[0])
	}
	if results[1].Name != "b-broken.json" || results[1].Err == nil {
		t.Fatalf("broken file was not reported: %+v", results[1])
	}
	if results[2].Name != "c-duplicate.json" || results[2].Err == nil {
		t.Fatalf("duplicate profile was not reported: %+v", results[2])
	}
	if !strings.Contains(results[2].Err.Error(), "duplicate rule profile") {
		t.Fatalf("unexpected duplicate error: %v", results[2].Err)
	}
}

func TestInspectDirReportsMissingDirectory(t *testing.T) {
	t.Parallel()

	_, err := InspectDir(filepath.Join(t.TempDir(), "absent"))
	if err == nil {
		t.Fatal("expected a missing rules directory to fail")
	}
	if !os.IsNotExist(err) {
		t.Fatalf("expected a not-exist error, got %v", err)
	}
}
