package ruleadmin

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aegis-ssh-mcp/internal/command"
	"aegis-ssh-mcp/internal/rulerequest"
	"aegis-ssh-mcp/internal/rules"
)

const fixtureProfile = `{
  "profile_name": "test-readonly",
  "executable_whitelist_regex": [
    "^df$",
    "^uptime$"
  ],
  "whitelist_regex": [
    "^df$",
    "^uptime$"
  ],
  "blacklist_regex": [
    ";"
  ]
}
`

const fixtureHostConfig = `{
  "config_type": "host",
  "alias": "alpha-host",
  "host_ip": "192.0.2.10",
  "ssh_port": 22,
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/alpha-host_ed25519",
  "rule_profile": "test-readonly",
  "timeout_seconds": 30,
  "host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "api_keys": [
    "synthetic-token-alpha"
  ]
}
`

const fixtureDynamicConfig = `{
  "config_type": "dynamic",
  "alias": "alpha-dynamic",
  "ssh_port": 22,
  "ssh_user": "ops",
  "auth_method": "key",
  "key_path": "/keys/alpha-dynamic_ed25519",
  "rule_profile": "test-readonly",
  "timeout_seconds": 30,
  "pinned_hosts": {
    "192.0.2.10": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  },
  "api_keys": [
    "synthetic-token-dynamic"
  ]
}
`

type fixture struct {
	root       string
	configsDir string
	rulesDir   string
	stateDir   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root := t.TempDir()
	f := &fixture{
		root:       root,
		configsDir: filepath.Join(root, "configs"),
		rulesDir:   filepath.Join(root, "rules"),
		stateDir:   filepath.Join(root, "state"),
	}
	for _, dir := range []string{f.configsDir, f.rulesDir, f.stateDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	f.writeFile(t, filepath.Join(f.configsDir, "alpha-host.json"), fixtureHostConfig)
	f.writeFile(t, filepath.Join(f.configsDir, "alpha-dynamic.json"), fixtureDynamicConfig)
	f.writeFile(t, filepath.Join(f.rulesDir, "test-readonly.json"), fixtureProfile)
	return f
}

func (f *fixture) writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func (f *fixture) profilePath() string {
	return filepath.Join(f.rulesDir, "test-readonly.json")
}

func (f *fixture) profileText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(f.profilePath())
	if err != nil {
		t.Fatalf("read profile: %v", err)
	}
	return string(data)
}

func (f *fixture) store(t *testing.T) *rulerequest.Store {
	t.Helper()
	store, err := rulerequest.Open(filepath.Join(f.stateDir, rulerequest.StateFileName))
	if err != nil {
		t.Fatalf("open state store: %v", err)
	}
	return store
}

func (f *fixture) fileRequest(t *testing.T, host, target, command, rule string) rulerequest.Request {
	t.Helper()
	request, _, err := f.store(t).File(host, target, command, rule)
	if err != nil {
		t.Fatalf("file request %q: %v", command, err)
	}
	return request
}

func (f *fixture) run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := RunCLI(args, Environment{
		ConfigsDir: f.configsDir,
		RulesDir:   f.rulesDir,
		StateDir:   f.stateDir,
		Operator:   "alice",
		Stdin:      strings.NewReader(stdin),
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	return code, stdout.String(), stderr.String()
}

func TestListShowsPendingRequestsAndActiveDenials(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	code, stdout, stderr := f.run(t, "", "list")
	if code != 0 || stderr != "" || !strings.Contains(stdout, "No pending rule requests.") {
		t.Fatalf("empty list: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	fixed := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")
	dynamic := f.fileRequest(t, "alpha-dynamic", "192.0.2.10", "uptime extra", "^uptime extra$")
	code, stdout, stderr = f.run(t, "", "list")
	if code != 0 || stderr != "" {
		t.Fatalf("list: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"Pending rule requests: 2",
		"Request " + fixed.ID,
		"Host:         alpha-host",
		"Command:      df -h",
		"Derived rule: ^df -h$",
		"Request " + dynamic.ID,
		"Host:         alpha-dynamic",
		"Target host:  192.0.2.10",
		"Command:      uptime extra",
		"Derived rule: ^uptime extra$",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list output missing %q:\n%s", want, stdout)
		}
	}

	if code, _, stderr := f.run(t, "", "deny", fixed.ID); code != 0 {
		t.Fatalf("deny: code=%d stderr=%q", code, stderr)
	}
	code, stdout, _ = f.run(t, "", "list")
	if code != 0 {
		t.Fatalf("list after deny: code=%d", code)
	}
	for _, want := range []string{
		"Pending rule requests: 1",
		"Active denial cooldowns: 1",
		"Command: df -h",
		"Request: " + fixed.ID,
		"Until:   ",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list after deny missing %q:\n%s", want, stdout)
		}
	}
}

func TestApproveWritesDerivedRuleAndShowsAllowsAndRefusals(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	request := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")

	code, stdout, stderr := f.run(t, "", "approve", request.ID, "--yes")
	if code != 0 {
		t.Fatalf("approve: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"Rule request " + request.ID,
		"Host:          alpha-host",
		"Command:       df -h",
		"Derived rule:  ^df -h$",
		"What this rule allows:",
		"  - df -h",
		"Nearest commands this rule still refuses:",
		"  - df -h extra",
		"  - df -h --help",
		"Approved request " + request.ID,
		"written to rules/test-readonly.json",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("approve output missing %q:\n%s", want, stdout)
		}
	}

	engine, err := rules.NewEngine(f.rulesDir)
	if err != nil {
		t.Fatalf("reload engine: %v", err)
	}
	requireEngineAllows(t, engine, "df -h")
	requireEngineRefuses(t, engine, "df -h extra")
	requireEngineRefuses(t, engine, "df -i")
	requireEngineAllows(t, engine, "uptime")

	store := f.store(t)
	if got := len(store.Pending("alpha-host")); got != 0 {
		t.Fatalf("approved request still pending: %d", got)
	}
	decisions, err := store.PendingDecisions()
	if err != nil || len(decisions) != 1 {
		t.Fatalf("decisions = %+v err=%v", decisions, err)
	}
	decision := decisions[0]
	if decision.Decision != rulerequest.DecisionApproved || decision.Operator != "alice" ||
		decision.RequestID != request.ID || decision.RequestedCommand != "df -h" ||
		decision.DerivedRule != "^df -h$" || decision.ApprovedRule != "" {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestApproveEditedRuleShowsBroaderAllowancesAndWritesIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	request := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")
	edited := `^df(\s+.*)?$`

	code, stdout, stderr := f.run(t, "", "approve", "--rule", edited, request.ID, "--yes")
	if code != 0 {
		t.Fatalf("approve edited: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"Derived rule:  ^df -h$",
		"Edited rule:   " + edited,
		"Rule to write: " + edited + " (edited)",
		"(neighbouring command now allowed by this rule)",
		"(none of the checked neighbouring commands; the rule is broader than the request)",
		"(edited rule)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("edited approve output missing %q:\n%s", want, stdout)
		}
	}

	profile := f.profileText(t)
	var decoded struct {
		WhitelistRegex []string `json:"whitelist_regex"`
	}
	if err := json.Unmarshal([]byte(profile), &decoded); err != nil {
		t.Fatalf("decode updated profile: %v\n%s", err, profile)
	}
	count := 0
	for _, pattern := range decoded.WhitelistRegex {
		if pattern == edited {
			count++
		}
		if pattern == "^df -h$" {
			t.Fatalf("edited approval wrote the derived rule too:\n%s", profile)
		}
	}
	if count != 1 {
		t.Fatalf("edited rule appears %d times in whitelist_regex, want once:\n%s", count, profile)
	}
	engine, err := rules.NewEngine(f.rulesDir)
	if err != nil {
		t.Fatalf("reload engine: %v", err)
	}
	requireEngineAllows(t, engine, "df -h")
	requireEngineAllows(t, engine, "df -i")
	requireEngineAllows(t, engine, "df -h extra")
	requireEngineRefuses(t, engine, "uptime extra")

	decisions, err := f.store(t).PendingDecisions()
	if err != nil || len(decisions) != 1 {
		t.Fatalf("decisions = %+v err=%v", decisions, err)
	}
	if decisions[0].DerivedRule != "^df -h$" || decisions[0].ApprovedRule != edited {
		t.Fatalf("edited decision = %+v", decisions[0])
	}
}

func TestApproveConfirmationDeclinesUnlessAccepted(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		stdin    string
		wantCode int
		wantRule bool
	}{
		{"declined", "n\n", 1, false},
		{"empty answer", "\n", 1, false},
		{"no input", "", 1, false},
		{"accepted", "y\n", 0, true},
		{"accepted yes", "YES\n", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			request := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")

			code, stdout, stderr := f.run(t, tc.stdin, "approve", request.ID)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d (stderr %q)", code, tc.wantCode, stderr)
			}
			if !strings.Contains(stdout, "Write this rule to rules/test-readonly.json? [y/N]:") {
				t.Fatalf("confirmation prompt missing:\n%s", stdout)
			}
			written := strings.Contains(f.profileText(t), "^df -h$")
			if written != tc.wantRule {
				t.Fatalf("rule written=%v, want %v", written, tc.wantRule)
			}
			pending := len(f.store(t).Pending("alpha-host"))
			if tc.wantRule && pending != 0 || !tc.wantRule && pending != 1 {
				t.Fatalf("pending count = %d after confirmation answer %q", pending, tc.stdin)
			}
			if !tc.wantRule && !strings.Contains(stderr, "not approved; the request is still pending") {
				t.Fatalf("decline message missing from stderr %q", stderr)
			}
		})
	}
}

func TestApproveRefusesInvalidUnanchoredAndMismatchedRules(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		rule    string
		wantErr string
	}{
		{"not anchored at start", "df -h$", "must start with ^"},
		{"not anchored at end", "^df -h", "must end with an unescaped $"},
		{"escaped end anchor", `^df -h\$`, "must end with an unescaped $"},
		{"invalid regex", "^df[$", "not a valid regular expression"},
		{"does not allow requested command", "^free$", "does not allow the requested command"},
		{"already present", "^df$", "already present"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			request := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")
			before := f.profileText(t)

			code, _, stderr := f.run(t, "", "approve", request.ID, "--rule", tc.rule, "--yes")
			if code != 1 {
				t.Fatalf("code = %d, want 1 (stderr %q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Fatalf("stderr %q does not contain %q", stderr, tc.wantErr)
			}
			if f.profileText(t) != before {
				t.Fatal("refused approval changed the profile file")
			}
			if got := len(f.store(t).Pending("alpha-host")); got != 1 {
				t.Fatalf("refused approval removed the request: %d pending", got)
			}
			if decisions, err := f.store(t).PendingDecisions(); err != nil || len(decisions) != 0 {
				t.Fatalf("refused approval queued decisions: %+v err=%v", decisions, err)
			}
		})
	}
}

func TestApproveRefusesWhenRequestIsUnknownOrAlreadyAllowed(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	request := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")

	code, _, stderr := f.run(t, "", "approve", "no-such-request", "--yes")
	if code != 1 || !strings.Contains(stderr, "no pending rule request") {
		t.Fatalf("unknown request: code=%d stderr=%q", code, stderr)
	}

	// A later manual edit that already allows the command makes the approval
	// stale and it must not add a duplicate rule.
	allowed := strings.Replace(
		fixtureProfile,
		"\"whitelist_regex\": [\n    \"^df$\",\n    \"^uptime$\"\n  ]",
		"\"whitelist_regex\": [\n    \"^df$\",\n    \"^uptime$\",\n    \"^df -h$\"\n  ]",
		1,
	)
	if allowed == fixtureProfile {
		t.Fatal("fixture replacement did not change the profile")
	}
	f.writeFile(t, f.profilePath(), allowed)
	code, _, stderr = f.run(t, "", "approve", request.ID, "--yes")
	if code != 1 || !strings.Contains(stderr, "already allowed") {
		t.Fatalf("stale approval: code=%d stderr=%q", code, stderr)
	}
	if strings.Count(f.profileText(t), "^df -h$") != 1 {
		t.Fatal("stale approval changed the profile file")
	}
}

func TestApproveRefusesMissingHostOrProfile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ghost := f.fileRequest(t, "ghost-host", "", "df -h", "^df -h$")
	code, _, stderr := f.run(t, "", "approve", ghost.ID, "--yes")
	if code != 1 || !strings.Contains(stderr, "is not configured") {
		t.Fatalf("missing host: code=%d stderr=%q", code, stderr)
	}

	request := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")
	missingProfile := strings.Replace(fixtureHostConfig, `"test-readonly"`, `"missing-profile"`, 1)
	f.writeFile(t, filepath.Join(f.configsDir, "alpha-host.json"), missingProfile)
	code, _, stderr = f.run(t, "", "approve", request.ID, "--yes")
	if code != 1 || !strings.Contains(stderr, `rule profile "missing-profile" was not found`) {
		t.Fatalf("missing profile: code=%d stderr=%q", code, stderr)
	}
}

func TestDenyRemembersCooldownForFiling(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	request := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")

	code, stdout, stderr := f.run(t, "", "deny", request.ID)
	if code != 0 {
		t.Fatalf("deny: code=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"Denied request " + request.ID,
		"on host alpha-host",
		`"df -h" cannot be requested again`,
		"denial cooldown",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("deny output missing %q:\n%s", want, stdout)
		}
	}

	store := f.store(t)
	if got := len(store.Pending("alpha-host")); got != 0 {
		t.Fatalf("denied request still pending: %d", got)
	}
	denials, err := store.ActiveDenials()
	if err != nil || len(denials) != 1 {
		t.Fatalf("active denials = %+v err=%v", denials, err)
	}
	denial := denials[0]
	if denial.RequestID != request.ID || denial.Host != "alpha-host" ||
		denial.ExpiresAt.Sub(denial.DeniedAt) != rulerequest.DenialCooldown {
		t.Fatalf("stored denial = %+v", denial)
	}
	if _, _, err := store.File("alpha-host", "", "df -h", "^df -h$"); !errors.Is(err, rulerequest.ErrDenied) {
		t.Fatalf("re-file after denial error = %v, want ErrDenied", err)
	}
	decisions, err := store.PendingDecisions()
	if err != nil || len(decisions) != 1 || decisions[0].Decision != rulerequest.DecisionDenied ||
		decisions[0].DerivedRule != "^df -h$" || decisions[0].Operator != "alice" {
		t.Fatalf("denial decision = %+v err=%v", decisions, err)
	}

	code, _, stderr = f.run(t, "", "deny", "no-such-request")
	if code != 1 || !strings.Contains(stderr, "not found") {
		t.Fatalf("unknown deny: code=%d stderr=%q", code, stderr)
	}
}

func TestApproveDynamicRequestShowsAndRecordsTargetHost(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	request := f.fileRequest(t, "alpha-dynamic", "192.0.2.10", "df -h", "^df -h$")

	code, stdout, stderr := f.run(t, "", "approve", request.ID, "--yes")
	if code != 0 {
		t.Fatalf("approve dynamic: code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "Target host:   192.0.2.10") {
		t.Errorf("dynamic approval header missing target host:\n%s", stdout)
	}
	decisions, err := f.store(t).PendingDecisions()
	if err != nil || len(decisions) != 1 || decisions[0].TargetHost != "192.0.2.10" {
		t.Fatalf("dynamic decision = %+v err=%v", decisions, err)
	}
}

func TestApprovalRefusesProfileChangedDuringConfirmation(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	first := f.fileRequest(t, "alpha-host", "", "df -h", "^df -h$")
	second := f.fileRequest(t, "alpha-host", "", "df -i", "^df -i$")

	env := Environment{
		ConfigsDir: f.configsDir,
		RulesDir:   f.rulesDir,
		StateDir:   f.stateDir,
		Operator:   "alice",
	}
	store := f.store(t)
	plan, err := prepareApproval(store, approveOptions{requestID: first.ID}, env)
	if err != nil {
		t.Fatalf("prepare first approval: %v", err)
	}

	// A second approval of the same profile lands while the first operator is
	// still at the confirmation prompt.
	if code, _, stderr := f.run(t, "", "approve", second.ID, "--yes"); code != 0 {
		t.Fatalf("approve second: code=%d stderr=%q", code, stderr)
	}

	err = applyApproval(store, env, plan)
	if err == nil || !strings.Contains(err.Error(), "changed while the approval was being confirmed") {
		t.Fatalf("apply approval against the changed profile = %v, want a refusal", err)
	}

	profile := f.profileText(t)
	if !strings.Contains(profile, "^df -i$") {
		t.Fatalf("second approval's rule is missing from the profile:\n%s", profile)
	}
	if strings.Contains(profile, "^df -h$") {
		t.Fatalf("refused approval wrote its rule over the profile:\n%s", profile)
	}
	pending := store.Pending("alpha-host")
	if len(pending) != 1 || pending[0].ID != first.ID {
		t.Fatalf("pending after the refused approval = %+v, want only %s", pending, first.ID)
	}
	decisions, err := store.PendingDecisions()
	if err != nil || len(decisions) != 1 || decisions[0].RequestID != second.ID {
		t.Fatalf("decisions = %+v err=%v, want only the second approval", decisions, err)
	}
}

func TestUsageErrorsAndUnusableStateReportExitCodes(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	for _, args := range [][]string{
		{},
		{"unknown"},
		{"list", "extra"},
		{"approve"},
		{"approve", "--rule"},
		{"approve", "--rule=", "id"},
		{"approve", "--bogus", "id"},
		{"deny"},
		{"deny", "one", "two"},
	} {
		code, _, _ := f.run(t, "", args...)
		if code != 2 {
			t.Errorf("args %q: code = %d, want 2", args, code)
		}
	}

	helpCode, helpOut, _ := f.run(t, "", "--help")
	if helpCode != 0 || !strings.Contains(helpOut, "approve <request-id>") {
		t.Fatalf("help: code=%d stdout=%q", helpCode, helpOut)
	}

	blocker := filepath.Join(f.root, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := RunCLI([]string{"list"}, Environment{
		ConfigsDir: f.configsDir,
		RulesDir:   f.rulesDir,
		StateDir:   blocker,
		Operator:   "alice",
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if code != 1 || !strings.Contains(stderr.String(), "could not") {
		t.Fatalf("unusable state: code=%d stderr=%q", code, stderr.String())
	}
}

func TestDisplayTextEscapesInvisibleCharacters(t *testing.T) {
	t.Parallel()

	if got := displayText("df\u202e -h"); got != `df\u202e -h` {
		t.Fatalf("displayText of bidi-override command = %q", got)
	}
	// One code point per invisibility class: a variation selector, the
	// combining grapheme joiner, the Braille pattern blank, the Hangul
	// fillers, a tag character past the basic plane and an unattached
	// combining mark.  All render blank or zero-width, so each must be
	// escaped rather than printed raw.
	classes := []struct {
		name string
		r    rune
		want string
	}{
		{"variation selector", '\uFE0F', `\ufe0f`},
		{"combining grapheme joiner", '\u034F', `\u034f`},
		{"braille pattern blank", '\u2800', `\u2800`},
		{"hangul choseong filler", '\u115F', `\u115f`},
		{"hangul jungseong filler", '\u1160', `\u1160`},
		{"hangul filler", '\u3164', `\u3164`},
		{"halfwidth hangul filler", '\uFFA0', `\uffa0`},
		{"tag latin small letter a", '\U000E0061', `\U000e0061`},
		{"unattached combining acute", '\u0301', `\u0301`},
	}
	for _, tc := range classes {
		got := displayText("df " + string(tc.r) + " -h")
		want := "df " + tc.want + " -h"
		if got != want {
			t.Errorf("%s: displayText = %q, want %q", tc.name, got, want)
		}
	}
	// A mark attached to a base character stays as written, so decomposed
	// text displays unchanged.  A mark after a collapsed space has no base.
	if got := displayText("df\u0301 -h"); got != "df\u0301 -h" {
		t.Errorf("displayText of an attached mark = %q", got)
	}
	if got := displayText("cafe\u0301"); got != "cafe\u0301" {
		t.Errorf("displayText changed decomposed text to %q", got)
	}
	if got := displayText("a\nb\t c"); got != "a b c" {
		t.Fatalf("displayText collapsed whitespace to %q", got)
	}
	if got := displayText("plain df -h"); got != "plain df -h" {
		t.Fatalf("displayText changed plain text to %q", got)
	}
}

func TestListEscapesInvisibleCharactersInStoredCommand(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	request := f.fileRequest(t, "alpha-host", "", "df\u202e -h", "^df\u202e -h$")

	code, stdout, stderr := f.run(t, "", "list")
	if code != 0 {
		t.Fatalf("list: code=%d stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "\u202e") {
		t.Fatalf("list printed a raw bidi override:\n%q", stdout)
	}
	if !strings.Contains(stdout, `df\u202e -h`) {
		t.Fatalf("list output missing escaped command:\n%q", stdout)
	}
	if !strings.Contains(stdout, request.ID) {
		t.Fatalf("list output missing request id %s", request.ID)
	}
}

func requireEngineAllows(t *testing.T, engine *rules.Engine, raw string) {
	t.Helper()
	if !engineAllows(engine, raw) {
		t.Fatalf("command %q was refused, want allowed", raw)
	}
}

func requireEngineRefuses(t *testing.T, engine *rules.Engine, raw string) {
	t.Helper()
	if engineAllows(engine, raw) {
		t.Fatalf("command %q was allowed, want refused", raw)
	}
}

func engineAllows(engine *rules.Engine, raw string) bool {
	parsed, err := command.Parse(raw)
	if err != nil {
		return false
	}
	return engine.Validate("test-readonly", parsed).Passed
}
