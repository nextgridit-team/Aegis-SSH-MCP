package check

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"aegis-ssh-mcp/internal/audit"
)

func TestRunCLIJSONReportsProblemsAndKeepsSecretsOut(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-10")
	host, port := closedPort(t)
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias:       "pw-host",
		hostIP:      host,
		port:        port,
		profile:     "tight",
		password:    "synthetic-password-value",
		fingerprint: gossh.FingerprintSHA256(fixture.hostKey.pub),
		timeout:     1,
		apiKey:      "synthetic-password-host-token",
	})

	var stdout, stderr, auditLog bytes.Buffer
	logger := audit.NewWithWriter(&auditLog)
	code := RunCLI([]string{"--json"}, Environment{
		ConfigsDir: fixture.configsDir,
		RulesDir:   fixture.rulesDir,
		Logger:     logger,
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr=%s", code, stderr.String())
	}
	var report Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode JSON report: %v\n%s", err, stdout.String())
	}
	if report.OK || len(report.Hosts) != 2 {
		t.Fatalf("unexpected JSON report: %+v", report)
	}
	for _, secret := range []string{
		"synthetic-bearer-token-value", "synthetic-password-host-token", "synthetic-password-value",
	} {
		if strings.Contains(stdout.String(), secret) || strings.Contains(stderr.String(), secret) ||
			strings.Contains(auditLog.String(), secret) {
			t.Fatalf("output or audit log leaked %q", secret)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestRunCLITextShowsWrongAndWhatToDo(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-11")
	host, port := closedPort(t)
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias:       "down-host",
		hostIP:      host,
		port:        port,
		profile:     "tight",
		keyPath:     fixture.keyPath,
		fingerprint: fixture.fingerprint,
		timeout:     1,
		apiKey:      "synthetic-token-down",
	})

	var stdout, stderr bytes.Buffer
	code := RunCLI(nil, Environment{
		ConfigsDir: fixture.configsDir,
		RulesDir:   fixture.rulesDir,
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	text := stdout.String()
	for _, want := range []string{
		"Host down-host", "[problem] port:", "cannot reach", "Check that sshd is running",
		"Host web-11", "Rule profiles",
		"tight (tight.json): no loose rules found",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("text output missing %q:\n%s", want, text)
		}
	}
}

func TestRunCLITextShowsLooseRuleGuidance(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-12")
	writeRuleFile(t, fixture.rulesDir, "loose.json", `{
  "profile_name": "loose",
  "executable_whitelist_regex": ["^bash$"],
  "whitelist_regex": ["^bash(\\s+.*)?$"]
}`)
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias: "web-13", hostIP: fixture.host, port: fixture.port, profile: "loose",
		keyPath: fixture.keyPath, fingerprint: fixture.fingerprint, timeout: 3, apiKey: "synthetic-token-13",
	})
	var stdout, stderr bytes.Buffer
	code := RunCLI([]string{"--host", "web-13"}, Environment{
		ConfigsDir: fixture.configsDir,
		RulesDir:   fixture.rulesDir,
		Stdout:     &stdout,
		Stderr:     &stderr,
	})
	if code != 1 {
		t.Fatalf("exit code = %d, want 1; stderr=%s", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{
		"loose (loose.json)", "loose rule(s) to look at",
		"unrestricted-arguments", "why:", "tighter example:",
		"program-launcher",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("loose output missing %q:\n%s", want, text)
		}
	}
}

func TestRunCLIHostFilterAndExitCodes(t *testing.T) {
	t.Parallel()

	fixture := setupGoodHost(t, "web-14")
	writeRuleFile(t, fixture.rulesDir, "loose.json", `{
  "profile_name": "loose",
  "executable_whitelist_regex": ["^bash$"],
  "whitelist_regex": ["^bash(\\s+.*)?$"]
}`)
	writeHostConfig(t, fixture.configsDir, hostConfigOptions{
		alias: "web-15", hostIP: fixture.host, port: fixture.port, profile: "loose",
		keyPath: fixture.keyPath, fingerprint: fixture.fingerprint, timeout: 3, apiKey: "synthetic-token-15",
	})

	var stdout, stderr bytes.Buffer
	env := Environment{ConfigsDir: fixture.configsDir, RulesDir: fixture.rulesDir, Stdout: &stdout, Stderr: &stderr}
	if code := RunCLI([]string{"--host", "web-14"}, env); code != 0 {
		t.Fatalf("filtered good host exit code = %d, want 0; out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if strings.Contains(stdout.String(), "web-15") {
		t.Fatalf("filtered run included another host: %s", stdout.String())
	}

	cases := []struct {
		name string
		args []string
		env  Environment
		want int
	}{
		{name: "unknown flag", args: []string{"--bogus"}, env: env, want: 2},
		{name: "extra argument", args: []string{"extra"}, env: env, want: 2},
		{name: "unknown host alias", args: []string{"--host", "absent"}, env: env, want: 2},
		{name: "missing configs dir", env: Environment{
			ConfigsDir: filepath.Join(fixture.configsDir, "absent"), RulesDir: fixture.rulesDir,
			Stdout: &stdout, Stderr: &stderr,
		}, want: 2},
		{name: "help", args: []string{"--help"}, env: env, want: 0},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			tc.env.Stdout = &out
			tc.env.Stderr = &errOut
			if code := RunCLI(tc.args, tc.env); code != tc.want {
				t.Fatalf("exit code = %d, want %d; out=%s err=%s", code, tc.want, out.String(), errOut.String())
			}
			if tc.name == "help" && !strings.Contains(errOut.String(), "Usage: aegis-ssh-mcp check") {
				t.Fatalf("help text missing usage: %s", errOut.String())
			}
		})
	}
}
