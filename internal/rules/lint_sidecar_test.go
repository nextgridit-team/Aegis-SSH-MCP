package rules

import (
	"os"
	"strings"
	"testing"
)

const looseProfileBody = `{
  "profile_name": "p",
  "executable_whitelist_regex": ["^df$"],
  "whitelist_regex": ["^df(\\s+.*)?$"]
}`

func sidecarPathFor(profilePath string) string {
	return strings.TrimSuffix(profilePath, ".json") + lintSidecarSuffix
}

func TestLintSidecarSuppressesRecordedFinding(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	profilePath := writeProfile(t, dir, "profile.json", looseProfileBody)
	sidecar := `{
  "profile_name": "p",
  "lint_exceptions": [
    {"rule": "unrestricted-arguments", "pattern": "^df(\\s+.*)?$", "reason": "df only prints filesystem usage"}
  ]
}
`
	if err := os.WriteFile(sidecarPathFor(profilePath), []byte(sidecar), 0o600); err != nil {
		t.Fatalf("write sidecar: %v", err)
	}
	profile, err := loadProfile(profilePath)
	if err != nil {
		t.Fatalf("load profile with sidecar: %v", err)
	}
	if findings := profile.LooseRules(); len(findings) != 0 {
		t.Fatalf("sidecar exception did not suppress the finding: %+v", findings)
	}

	controlPath := writeProfile(t, t.TempDir(), "profile.json", looseProfileBody)
	control, err := loadProfile(controlPath)
	if err != nil {
		t.Fatalf("load control profile: %v", err)
	}
	if !hasFinding(control.LooseRules(), RuleUnrestrictedArguments) {
		t.Fatal("control profile without a sidecar did not report the loose rule")
	}
}

func TestLintSidecarIsNotACandidateRuleFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	profilePath := writeProfile(t, dir, "profile.json", looseProfileBody)
	sidecar := `{"profile_name":"p","lint_exceptions":[]}`
	if err := os.WriteFile(sidecarPathFor(profilePath), []byte(sidecar), 0o600); err != nil {
		t.Fatalf("write sidecar: %v", err)
	}
	files, err := InspectDir(dir)
	if err != nil {
		t.Fatalf("inspect dir: %v", err)
	}
	if len(files) != 1 || files[0].Name != "profile.json" || files[0].Err != nil {
		t.Fatalf("sidecar was treated as a rule file: %+v", files)
	}
}

func TestLintSidecarRejectsInvalidContent(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		profile string
		sidecar string
		want    string
	}{
		{
			name:    "wrong profile name",
			profile: looseProfileBody,
			sidecar: `{"profile_name":"other","lint_exceptions":[]}`,
			want:    "does not match profile",
		},
		{
			name:    "missing profile name",
			profile: looseProfileBody,
			sidecar: `{"lint_exceptions":[]}`,
			want:    "missing required field: profile_name",
		},
		{
			name:    "unknown rule",
			profile: looseProfileBody,
			sidecar: `{"profile_name":"p","lint_exceptions":[{"rule":"no-such-rule","pattern":"^df(\\s+.*)?$","reason":"x"}]}`,
			want:    "unknown rule",
		},
		{
			name:    "pattern not in profile",
			profile: looseProfileBody,
			sidecar: `{"profile_name":"p","lint_exceptions":[{"rule":"unrestricted-arguments","pattern":"^free(\\s+.*)?$","reason":"x"}]}`,
			want:    "not a pattern in this profile",
		},
		{
			name:    "empty reason",
			profile: looseProfileBody,
			sidecar: `{"profile_name":"p","lint_exceptions":[{"rule":"unrestricted-arguments","pattern":"^df(\\s+.*)?$","reason":" "}]}`,
			want:    "reason must not be empty",
		},
		{
			name:    "unknown field",
			profile: looseProfileBody,
			sidecar: `{"profile_name":"p","lint_exceptions":[],"extra":true}`,
			want:    "unknown field",
		},
		{
			name:    "trailing content",
			profile: looseProfileBody,
			sidecar: `{"profile_name":"p","lint_exceptions":[]} {}`,
			want:    "unexpected trailing content",
		},
		{
			name:    "malformed json",
			profile: looseProfileBody,
			sidecar: `{"profile_name":`,
			want:    "parsing",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			profilePath := writeProfile(t, dir, "profile.json", tc.profile)
			if err := os.WriteFile(sidecarPathFor(profilePath), []byte(tc.sidecar), 0o600); err != nil {
				t.Fatalf("write sidecar: %v", err)
			}
			_, err := loadProfile(profilePath)
			if err == nil {
				t.Fatal("expected invalid sidecar to be refused")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestLintSidecarMissingIsOptional(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	profilePath := writeProfile(t, dir, "profile.json", looseProfileBody)
	if _, err := os.Stat(sidecarPathFor(profilePath)); !os.IsNotExist(err) {
		t.Fatalf("fixture unexpectedly has a sidecar: %v", err)
	}
	if _, err := loadProfile(profilePath); err != nil {
		t.Fatalf("profile without sidecar was refused: %v", err)
	}
}
